<?php
declare(strict_types=1);

namespace KeyVault\XServer;

use DateTimeImmutable;
use DateTimeZone;
use JsonException;
use PDO;
use PDOException;
use Throwable;

final class Application
{
    private PDO $pdo;
    private string $requestId;

    /** @var array<string,list<string>> */
    /** Routes a caller reaches before having a device token carry only keys and proofs, never an envelope. */
    private const KEYLESS_BODY_LIMIT = 262_144;
    private const READINESS_REQUIRED_COLUMNS = [
        'organizations' => ['organization_id'],
        'users' => ['user_id'],
        'devices' => ['scope', 'client_type', 'revoked_at', 'token_hash', 'bootstrap_credential_replaced_at'],
        'user_revocation_state' => ['organization_id', 'revision', 'minimum_epoch', 'row_sha256'],
        'revocation_history' => ['organization_id', 'revision', 'record_sha256', 'payload_json', 'signature'],
        'owner_signing_roots' => ['organization_id', 'user_id', 'device_id', 'signing_key_id', 'public_key_base64url', 'key_generation'],
        'vault_rotation_operations' => ['organization_id', 'operation_id', 'device_id', 'request_hash', 'record_json', 'signature'],
        'vault_rotation_snapshots' => ['organization_id', 'operation_id', 'space_id', 'revision', 'envelope_json'],
        'vault_recipient_keys' => ['device_id', 'user_id', 'organization_id', 'signing_key_id', 'signing_generation',
            'recipient_generation', 'recipient_public_key', 'signature'],
        'device_signing_keys' => ['organization_id', 'device_id', 'signing_key_id', 'key_generation', 'algorithm',
            'public_key_base64url', 'minimum_unlock_epoch', 'registry_revision', 'operation_id', 'row_sha256'],
        'signing_key_revocations' => ['device_id', 'signing_key_id', 'revocation_revision', 'minimum_epoch',
            'organization_id', 'row_sha256'],
        'invitations' => ['code_hash', 'claimed_at', 'expires_at', 'staff_protocol_version'],
        'staff_provisionings' => ['state', 'provisioning_token_hash', 'encrypted_owner_bundle_json', 'recipient_confirmation', 'sender_confirmation',
            'staff_signing_public_key',
            'shared_envelope_json', 'personal_envelope_json', 'expected_shared_revision'],
        'spaces' => ['revision', 'envelope_json', 'payload_hash'],
        'pending_shared_key_rotations' => ['space_id', 'operation_id', 'revision'],
        'staff_key_rotation_snapshots' => ['space_id', 'operation_id', 'revision', 'envelope_json'],
        'staff_key_rotation_deliveries' => ['space_id', 'revision', 'device_id', 'recipient_generation', 'encrypted_json'],
        'space_members' => ['space_id', 'user_id', 'permission'],
        'vault_rotation_deliveries' => ['space_id', 'revision', 'device_id', 'recipient_generation', 'encrypted_json'],
        'vault_rotation_exclusions' => ['space_id', 'revision', 'device_id', 'excluded_by_device_id', 'excluded_at'],
        'staff_status_events' => ['action', 'details_json'],
        'device_pairings' => ['pairing_id', 'organization_id', 'user_id', 'initiated_by_device_id', 'pairing_mode',
            'target_device_id', 'code_hash', 'state', 'new_device_id', 'new_device_name', 'client_type',
            'new_device_public_key', 'new_device_signing_public_key', 'sender_public_key', 'recipient_confirmation', 'sender_confirmation',
            'approver_public_key', 'encrypted_transfer_json', 'device_token_hash', 'device_certificate_json', 'recovery_approval_json',
            'expires_at', 'created_at', 'joined_at', 'approved_at', 'completed_at'],
        'owner_transfers' => ['transfer_id', 'organization_id', 'old_owner_user_id', 'target_user_id',
            'initiated_by_device_id', 'code_hash', 'state', 'target_public_key', 'owner_public_key',
            'encrypted_owner_bundle_json', 'wrapped_management_key_json', 'expires_at', 'created_at',
            'target_ready_at', 'owner_provisioned_at', 'target_wrapped_at', 'completed_at',
            'target_device_id', 'target_device_name', 'target_signing_key_json', 'rotation_candidate_json',
            'rotation_approval_json', 'rotation_generation', 'joined_by_device_id',
            'recipient_confirmation', 'sender_confirmation'],
        'auth_failures' => ['client_hash', 'failure_count', 'reset_at'],
    ];

    /** @var array<string,list<string>> */
    private const READINESS_USE_ONLY_COLUMNS = [
        'use_only_trust_registries' => ['organization_id', 'revision', 'iv', 'ciphertext'],
        'device_fill_keys' => ['device_id', 'user_id', 'organization_id', 'device_fill_key_id', 'key_generation',
            'algorithm', 'public_key_base64url', 'operation_id', 'created_at', 'updated_at', 'revoked_at', 'signature'],
        'use_only_shares' => ['share_id', 'organization_id', 'owner_user_id', 'recipient_user_id', 'scope_kind',
            'scope_root_id', 'access_mode', 'schema_version', 'created_at', 'revoked_at', 'revision',
            'created_by_device_id'],
        'use_only_catalog_entries' => ['share_id', 'entry_ref', 'schema_version', 'access_mode', 'usable', 'revision'],
        'use_only_credential_capsules' => ['share_id', 'entry_ref', 'recipient_device_id', 'device_fill_key_id',
            'schema_version', 'capsule_revision', 'algorithm', 'sender_public_key', 'salt', 'nonce', 'ciphertext',
            'ciphertext_sha256', 'catalog_envelope_json'],
    ];

    public function __construct(private Config $config, private Database $database)
    {
        $this->pdo = $database->pdo;
        $this->requestId = Security::uuidV4();
    }

    public function run(): void
    {
        try {
            $this->applyCommonHeaders();
            if ($this->method() === 'OPTIONS') $this->respond(null, 204);
            $this->route($this->method(), $this->path());
        } catch (ApiException $error) {
            $detail = ['code' => $error->errorCode, 'message' => $error->getMessage(), 'requestId' => $this->requestId];
            if ($error->currentRevision !== null) $detail['currentRevision'] = $error->currentRevision;
            $this->respond(['error' => $detail], $error->status);
        } catch (Throwable $error) {
            // Never return or log exception text, SQL, request bodies, authorization values, or encrypted envelopes.
            error_log('Key Vault request failed: ' . $this->requestId . ' ' . Database::failureOrigin($error));
            $this->respond(['error' => [
                'code' => 'INVALID_REQUEST',
                'message' => 'The request could not be processed',
                'requestId' => $this->requestId,
            ]], 500);
        }
    }

    private function route(string $method, string $path): void
    {
        if ($method === 'GET' && $path === '/api/v1/health') {
            $this->pdo->query('SELECT 1')->fetchColumn();
            $this->respond(['status' => 'ok']);
        }
        if ($method === 'GET' && $path === '/api/v1/meta') {
            $this->respond([
                'product' => 'key-vault-sync', 'apiVersion' => 1,
                'compatibleClientVersions' => [1], 'maxEnvelopeBytes' => $this->config->maxEnvelopeBytes,
            ]);
        }
        if ($method === 'GET' && $path === '/api/v1/readiness') $this->readiness();
        if ($method === 'POST' && preg_match('#^/api/v1/invitations/([^/]+)/claim$#D', $path, $matches) === 1) {
            $this->claimInvitation(rawurldecode($matches[1]));
        }
        if (preg_match('#^/api/v1/staff-provisioning/([^/]+)/wrapped$#D', $path, $matches) === 1 && $method === 'POST') {
            $this->submitStaffWrapped(Validator::uuid(rawurldecode($matches[1]), 'invitationId'));
        }
        if (preg_match('#^/api/v1/staff-provisioning/([^/]+)$#D', $path, $matches) === 1 && $method === 'GET') {
            $this->getStaffProvisioning(Validator::uuid(rawurldecode($matches[1]), 'invitationId'));
        }
        if ($method === 'POST' && $path === '/api/v1/devices/pair') {
            $this->startDevicePairing();
        }
        if (preg_match('#^/api/v1/devices/pair/([^/]+)/join$#D', $path, $matches) === 1 && $method === 'POST') {
            $this->joinDevicePairing(Validator::uuid(rawurldecode($matches[1]), 'pairingId'));
        }
        if (preg_match('#^/api/v1/devices/pair/([^/]+)/approve$#D', $path, $matches) === 1 && $method === 'POST') {
            $this->approveDevicePairing(Validator::uuid(rawurldecode($matches[1]), 'pairingId'));
        }
        if (preg_match('#^/api/v1/devices/pair/([^/]+)/complete$#D', $path, $matches) === 1 && $method === 'POST') {
            $this->completeDevicePairing(Validator::uuid(rawurldecode($matches[1]), 'pairingId'));
        }
        if (preg_match('#^/api/v1/devices/pair/([^/]+)/ack$#D', $path, $matches) === 1 && $method === 'POST') {
            $this->acknowledgeDevicePairing(Validator::uuid(rawurldecode($matches[1]), 'pairingId'));
        }
        if (preg_match('#^/api/v1/devices/pair/([^/]+)$#D', $path, $matches) === 1) {
            $pairingId = Validator::uuid(rawurldecode($matches[1]), 'pairingId');
            if ($method === 'GET') $this->getDevicePairing($pairingId);
            if ($method === 'DELETE') $this->cancelDevicePairing($pairingId);
        }
        if ($method === 'DELETE' && preg_match('#^/api/v1/devices/([^/]+)$#D', $path, $matches) === 1) {
            $this->revokeDevice(Validator::uuid(rawurldecode($matches[1]), 'deviceId'));
        }
        if ($method === 'PUT' && preg_match('#^/api/v1/devices/([^/]+)/signing-key$#D', $path, $matches) === 1) {
            $this->putDeviceSigningKey(Validator::uuid(rawurldecode($matches[1]), 'deviceId'));
        }
        if ($method === 'PUT' && preg_match('#^/api/v1/devices/([^/]+)/vault-recipient-key$#D', $path, $matches) === 1) {
            $this->putVaultRecipientKey(Validator::uuid(rawurldecode($matches[1]), 'deviceId'));
        }
        if ($method === 'GET' && $path === '/api/v1/devices/signing-state') $this->getDeviceSigningState();
        if ($method === 'POST' && $path === '/api/v1/owner/revocation-history/recovery-key') $this->registerOwnerRecoveryKey();
        if ($path === '/api/v1/owner/revocation-history/staff-keys' && in_array($method, ['GET', 'POST'], true)) {
            $this->ownerStaffRevocationKeys($method === 'POST');
        }
        if ($method === 'GET' && preg_match('#^/api/v1/owner/revocation-history/affected-devices/([^/]+)$#D', $path, $matches) === 1) {
            $this->listOwnerRevocationTargets(Validator::uuid(rawurldecode($matches[1]), 'userId'));
        }
        if ($method === 'GET' && $path === '/api/v1/devices/revocation-history') $this->getRevocationHistory();
        if ($path === '/api/v1/owner/revocation-history/checkpoint' && in_array($method, ['GET', 'POST'], true)) {
            $this->revocationCheckpoint($method === 'POST');
        }
        if ($method === 'GET' && $path === '/api/v1/devices') $this->listOwnDevices();
        if ($method === 'PUT' && $path === '/api/v1/devices/bootstrap-credential') $this->replaceBootstrapCredential();
        if ($method === 'GET' && $path === '/api/v1/devices/recover-current') $this->ownerRecoveryChallenge();
        if ($method === 'POST' && $path === '/api/v1/devices/recover-current') $this->recoverCurrentDevice();
        if ($path === '/api/v1/unlock-key/management-wrap') {
            if ($method === 'GET') $this->getManagementUnlockWrap();
        }
        if ($method === 'GET' && $path === '/api/v1/unlock-key/recipients') $this->getRotationRecipients();
        if ($method === 'PUT' && $path === '/api/v1/owner/key-rotation') {
            $this->respond($this->commitSignedOrganizationKeyRotation($this->ownerOnly(), $this->body()));
        }
        if ($path === '/api/v1/owner/staff-key-rotation') {
            if ($method === 'GET') $this->getPendingStaffRotations();
            if ($method === 'PUT') $this->respond($this->commitSignedStaffKeyRotation($this->ownerOnly(), $this->body()));
        }
        if ($method === 'GET' && preg_match('#^/api/v1/spaces/([^/]+)/(key-rotation|staff-key-rotation)$#D', $path, $matches) === 1) {
            $this->getRotationDelivery(Validator::uuid(rawurldecode($matches[1]), 'spaceId'), $matches[2] === 'staff-key-rotation');
        }
        if ($method === 'PUT' && $path === '/api/v1/unlock-key') $this->putUnlockKeyWraps();
        if ($method === 'GET' && $path === '/api/v1/spaces') $this->listSpaces();
        if ($method === 'POST' && $path === '/api/v1/spaces') $this->createSpace();
        if ($method === 'PUT' && preg_match('#^/api/v1/spaces/([^/]+)/recipient-proof$#D', $path, $matches) === 1) {
            $this->addRecipientProof(Validator::uuid($matches[1], 'spaceId'));
        }
        if (preg_match('#^/api/v1/spaces/([^/]+)/revisions$#D', $path, $matches) === 1 && $method === 'GET') {
            $this->listRevisions(Validator::uuid(rawurldecode($matches[1]), 'spaceId'));
        }
        if (preg_match('#^/api/v1/spaces/([^/]+)$#D', $path, $matches) === 1) {
            $spaceId = Validator::uuid(rawurldecode($matches[1]), 'spaceId');
            if ($method === 'HEAD') $this->headSpace($spaceId);
            if ($method === 'GET') $this->getSpace($spaceId);
            if ($method === 'PUT') $this->updateSpace($spaceId);
        }
        if ($method === 'GET' && $path === '/api/v1/owner/users') $this->listOwnerUsers();
        if ($method === 'GET' && $path === '/api/v1/owner/mirror-devices') $this->listMirrorDevices();
        if ($method === 'POST' && $path === '/api/v1/owner/mirror-devices') $this->createMirrorDevice();
        if ($method === 'POST' && $path === '/api/v1/owner/invitations') $this->createInvitation();
        if (preg_match('#^/api/v1/owner/staff-provisioning/([^/]+)/provision$#D', $path, $matches) === 1 && $method === 'POST') {
            $this->provisionStaff(Validator::uuid(rawurldecode($matches[1]), 'invitationId'));
        }
        if (preg_match('#^/api/v1/owner/staff-provisioning/([^/]+)/finalize$#D', $path, $matches) === 1 && $method === 'POST') {
            $this->finalizeStaff(Validator::uuid(rawurldecode($matches[1]), 'invitationId'));
        }
        if (preg_match('#^/api/v1/owner/staff-provisioning/([^/]+)$#D', $path, $matches) === 1 && $method === 'GET') {
            $this->getOwnerStaffProvisioning(Validator::uuid(rawurldecode($matches[1]), 'invitationId'));
        }
        if ($method === 'GET' && preg_match('#^/api/v1/owner/users/([^/]+)/personal-space$#D', $path, $matches) === 1) {
            $this->getPersonalSpace(Validator::uuid(rawurldecode($matches[1]), 'userId'));
        }
        if ($method === 'POST' && preg_match('#^/api/v1/owner/users/([^/]+)/suspend$#D', $path, $matches) === 1) {
            $this->suspendStaff(Validator::uuid(rawurldecode($matches[1]), 'userId'));
        }
        if ($method === 'POST' && preg_match('#^/api/v1/owner/users/([^/]+)/reactivate$#D', $path, $matches) === 1) {
            $this->reactivateStaff(Validator::uuid(rawurldecode($matches[1]), 'userId'));
        }
        if ($method === 'GET' && preg_match('#^/api/v1/owner/users/([^/]+)/status-events$#D', $path, $matches) === 1) {
            $this->listStaffStatusEvents(Validator::uuid(rawurldecode($matches[1]), 'userId'));
        }
        if ($method === 'POST' && preg_match('#^/api/v1/owner-transfer/([^/]+)/join$#D', $path, $matches) === 1) {
            $this->joinOwnerTransfer(Validator::uuid(rawurldecode($matches[1]), 'transferId'));
        }
        if ($method === 'POST' && preg_match('#^/api/v1/owner-transfer/([^/]+)/wrapped$#D', $path, $matches) === 1) {
            $this->wrapOwnerTransfer(Validator::uuid(rawurldecode($matches[1]), 'transferId'));
        }
        if ($method === 'GET' && preg_match('#^/api/v1/owner-transfer/([^/]+)$#D', $path, $matches) === 1) {
            $this->getTargetOwnerTransfer(Validator::uuid(rawurldecode($matches[1]), 'transferId'));
        }
        if ($method === 'GET' && preg_match('#^/api/v1/owner-transfer/([^/]+)/rotation$#D', $path, $matches) === 1) {
            $this->getOwnerTransferRotation(Validator::uuid(rawurldecode($matches[1]), 'transferId'));
        }
        if ($method === 'PUT' && preg_match('#^/api/v1/owner-transfer/([^/]+)/rotation$#D', $path, $matches) === 1) {
            $this->putOwnerTransferRotation(Validator::uuid(rawurldecode($matches[1]), 'transferId'));
        }
        if ($method === 'POST' && $path === '/api/v1/owner/transfer') $this->startOwnerTransfer();
        if ($method === 'POST' && preg_match('#^/api/v1/owner/transfer/([^/]+)/provision$#D', $path, $matches) === 1) {
            $this->provisionOwnerTransfer(Validator::uuid(rawurldecode($matches[1]), 'transferId'));
        }
        if ($method === 'POST' && preg_match('#^/api/v1/owner/transfer/([^/]+)/finalize$#D', $path, $matches) === 1) {
            $this->finalizeOwnerTransfer(Validator::uuid(rawurldecode($matches[1]), 'transferId'));
        }
        if ($method === 'GET' && preg_match('#^/api/v1/owner/transfer/([^/]+)$#D', $path, $matches) === 1) {
            $this->getOwnerTransfer(Validator::uuid(rawurldecode($matches[1]), 'transferId'));
        }
        if ($method === 'PUT' && preg_match('#^/api/v1/devices/([^/]+)/fill-key$#D', $path, $matches) === 1) {
            $this->putDeviceFillKey(Validator::uuid(rawurldecode($matches[1]), 'deviceId'));
        }
        if ($method === 'GET' && $path === '/api/v1/devices/fill-key') $this->getDeviceFillKey();
        if ($method === 'GET' && $path === '/api/v1/owner/use-only-trust') $this->getUseOnlyTrustRegistry();
        if ($method === 'PUT' && $path === '/api/v1/owner/use-only-trust') $this->putUseOnlyTrustRegistry();
        if ($method === 'POST' && $path === '/api/v1/use-only-shares') $this->createUseOnlyShare();
        if ($method === 'GET' && $path === '/api/v1/use-only-shares') $this->listUseOnlyShares();
        if ($method === 'PUT' && preg_match('#^/api/v1/use-only-shares/([^/]+)/catalog$#', $path, $matches)) {
            $this->migrateUseOnlyCatalog(Validator::uuid(rawurldecode($matches[1]), 'share_id'));
        }
        if ($method === 'GET' && preg_match('#^/api/v1/use-only-shares/([^/]+)$#D', $path, $matches) === 1) {
            $this->getUseOnlyShare(Validator::uuid(rawurldecode($matches[1]), 'share_id'));
        }
        if ($method === 'POST' && preg_match('#^/api/v1/use-only-shares/([^/]+)/revoke$#D', $path, $matches) === 1) {
            $this->revokeUseOnlyShare(Validator::uuid(rawurldecode($matches[1]), 'share_id'));
        }
        if ($method === 'PUT' && preg_match('#^/api/v1/use-only-shares/([^/]+)/capsules$#D', $path, $matches) === 1) {
            $this->putUseOnlyCapsules(Validator::uuid(rawurldecode($matches[1]), 'share_id'));
        }
        if ($method === 'GET' && $path === '/api/v1/use-only-fill/status') $this->getUseOnlyFillStatus();
        if ($method === 'GET' && $path === '/api/v1/use-only-fill/capsule') $this->getUseOnlyFillCapsule();
        if ($method === 'GET' && $path === '/api/v1/use-only-fill/recipient-keys') $this->listRecipientFillKeys();
        if ($method === 'GET' && $path === '/api/v1/owner/use-only-device-certificates') $this->listUseOnlyDeviceCertificates();
        if ($method === 'GET' && $path === '/api/v1/owner/use-only-enrollment-device') $this->getUseOnlyEnrollmentDevice();
        throw new ApiException(404, 'NOT_FOUND', 'Resource not found');
    }

    /** @return array{deviceId:string,userId:string,organizationId:string,role:string,scope:string,status:string} */
    private function authenticate(): array
    {
        $authorization = $this->header('Authorization') ?? '';
        $token = str_starts_with($authorization, 'Bearer ') ? substr($authorization, 7) : '';
        $actualHash = Security::tokenHash($token);
        $statement = $this->pdo->prepare('SELECT d.device_id, d.user_id, d.token_hash, d.scope,
            u.organization_id, u.role, u.status FROM devices d
            JOIN users u ON u.user_id = d.user_id
            WHERE d.token_hash = ? AND d.revoked_at IS NULL LIMIT 1');
        $statement->execute([$actualHash]);
        $row = $statement->fetch();
        if ($token === '' || !$row || !Security::safeHashEquals($actualHash, (string)$row['token_hash']) || $row['status'] !== 'active') {
            $this->recordAuthenticationFailure();
            throw new ApiException(401, 'UNAUTHORIZED', 'Valid device authentication is required');
        }
        $clear = $this->pdo->prepare('DELETE FROM auth_failures WHERE client_hash = ?');
        $clear->execute([$this->clientHash()]);
        $device = [
            'deviceId' => (string)$row['device_id'], 'userId' => (string)$row['user_id'],
            'organizationId' => (string)$row['organization_id'], 'role' => (string)$row['role'],
            'scope' => (string)$row['scope'],
            'status' => (string)$row['status'],
        ];
        $this->assertDeviceScope($device);
        return $device;
    }

    /** @return array{deviceId:string,userId:string,organizationId:string,role:string,scope:string,status:string} */
    private function authenticateRecoveryCandidate(): array
    {
        $authorization = $this->header('Authorization') ?? '';
        $token = str_starts_with($authorization, 'Bearer ') ? substr($authorization, 7) : '';
        $actualHash = Security::tokenHash($token);
        $statement = $this->pdo->prepare('SELECT d.device_id, d.user_id, d.token_hash, d.scope, d.revoked_at, d.self_recovery_allowed,
            u.organization_id, u.role, u.status FROM devices d
            JOIN users u ON u.user_id = d.user_id WHERE d.token_hash = ? LIMIT 1');
        $statement->execute([$actualHash]);
        $row = $statement->fetch();
        if ($token === '' || !$row || !Security::safeHashEquals($actualHash, (string)$row['token_hash']) ||
            $row['status'] !== 'active' || $row['scope'] !== 'full' || $row['revoked_at'] === null ||
            (int)$row['self_recovery_allowed'] !== 1) {
            $this->recordAuthenticationFailure();
            throw new ApiException(401, 'UNAUTHORIZED', 'Valid revoked full-device authentication is required');
        }
        $clear = $this->pdo->prepare('DELETE FROM auth_failures WHERE client_hash = ?');
        $clear->execute([$this->clientHash()]);
        return [
            'deviceId' => (string)$row['device_id'], 'userId' => (string)$row['user_id'],
            'organizationId' => (string)$row['organization_id'], 'role' => (string)$row['role'],
            'scope' => 'full', 'status' => (string)$row['status'],
        ];
    }

    /** @return array{deviceId:string,userId:string,organizationId:string,role:string,scope:string,status:string} */
    private function ownerOnly(): array
    {
        $device = $this->authenticate();
        if ($device['scope'] !== 'full') throw new ApiException(403, 'FORBIDDEN', 'Full device scope is required');
        if ($device['role'] !== 'owner') throw new ApiException(404, 'NOT_FOUND', 'Resource not found');
        return $device;
    }

    /** @param array{deviceId:string,userId:string,organizationId:string,role:string,scope:string,status:string} $device */
    private function assertDeviceScope(array $device): void
    {
        if ($device['scope'] !== 'mirror-read') return;
        $method = $this->method();
        $path = $this->path();
        $allowed = ($method === 'GET' && $path === '/api/v1/spaces') ||
            (in_array($method, ['GET', 'HEAD'], true) &&
             preg_match('#^/api/v1/spaces/[^/]+$#D', $path) === 1);
        if (!$allowed) throw new ApiException(403, 'FORBIDDEN', 'Mirror credentials are read-only');
    }

    private function claimInvitation(string $code): void
    {
        if ($code === '' || strlen($code) > 256) throw new ApiException(404, 'NOT_FOUND', 'Invitation is invalid or expired');
        $body = $this->body(limit: self::KEYLESS_BODY_LIMIT);
        $this->onlyKeys($body, ['invitationId', 'deviceId', 'deviceName', 'clientType', 'staffPublicKey',
            'protocolVersion', 'recipientConfirmation', 'provisioningToken', 'staffSigningPublicKey']);
        $version = $this->staffProtocolVersion($body['protocolVersion'] ?? 1);
        $invitationId = Validator::uuid($body['invitationId'] ?? null, 'invitationId');
        $deviceId = Validator::uuid($body['deviceId'] ?? null, 'deviceId');
        $deviceName = Validator::requiredString($body, 'deviceName', 128);
        $clientType = $this->pairingClientType($body['clientType'] ?? null);
        $staffPublicKey = $this->p256PublicKey($body['staffPublicKey'] ?? null, 'staffPublicKey');
        $staffSigningPublicKey = $body['staffSigningPublicKey'] ?? null;
        if (array_key_exists('staffSigningPublicKey', $body)) $this->base64UrlBytes($staffSigningPublicKey, 32, 'staffSigningPublicKey');
        $actualHash = Security::tokenHash($code);
        $provisioningToken = Security::secret();
        $recipientConfirmation = null;
        if ($version === 2) {
            $this->base64UrlBytes($body['recipientConfirmation'] ?? null, 32, 'recipientConfirmation');
            $this->base64UrlBytes($body['provisioningToken'] ?? null, 32, 'provisioningToken');
            $recipientConfirmation = $body['recipientConfirmation'];
            $provisioningToken = $body['provisioningToken'];
        } elseif (array_key_exists('recipientConfirmation', $body) || array_key_exists('provisioningToken', $body) || $staffSigningPublicKey !== null) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Version 2 staff claim fields require version 2');
        }
        $tokenHash = Security::tokenHash($provisioningToken);
        $now = $this->now();

        try {
            $invitation = $this->transaction(function () use ($invitationId, $actualHash, $deviceId, $deviceName,
                $clientType, $staffPublicKey, $tokenHash, $now, $version, $recipientConfirmation, $staffSigningPublicKey): ?array {
                $find = $this->pdo->prepare('SELECT i.*, u.status, u.role FROM invitations i
                    JOIN users u ON u.user_id = i.user_id
                    WHERE i.invitation_id = ? AND i.expires_at > ? FOR UPDATE');
                $find->execute([$invitationId, $now]);
                $row = $find->fetch();
                if (!$row || (int)$row['staff_protocol_version'] !== $version ||
                    $row['status'] !== 'invited' || !in_array($row['role'], ['member','manager'], true) ||
                    !Security::safeHashEquals($actualHash, (string)$row['code_hash'])) {
                    throw new ApiException(404, 'NOT_FOUND', 'Invitation is invalid or expired');
                }
                if ($row['claimed_at'] !== null) {
                    if ($version !== 2) throw new ApiException(404, 'NOT_FOUND', 'Invitation is invalid or expired');
                    $previous = $this->currentStaffProvisioning($invitationId, true);
                    if ($previous && in_array($previous['state'], ['key-ready','owner-provisioned','staff-wrapped'], true) &&
                        $previous['device_id'] === $deviceId && $previous['device_name'] === $deviceName &&
                        $previous['client_type'] === $clientType && $previous['staff_public_key'] === $staffPublicKey &&
                        $previous['recipient_confirmation'] === $recipientConfirmation && $previous['staff_signing_public_key'] === $staffSigningPublicKey &&
                        Security::safeHashEquals($tokenHash, (string)$previous['provisioning_token_hash'])) {
                        return $row;
                    }
                    $cancel = $this->pdo->prepare("UPDATE staff_provisionings SET state='cancelled', encrypted_owner_bundle_json=NULL,
                        recipient_confirmation=NULL, sender_confirmation=NULL, shared_envelope_json=NULL, personal_envelope_json=NULL
                        WHERE invitation_id=? AND state IN('key-ready','owner-provisioned','staff-wrapped')");
                    $cancel->execute([$invitationId]);
                    return null;
                }
                $claim = $this->pdo->prepare('UPDATE invitations SET claimed_at = ?
                    WHERE invitation_id = ? AND claimed_at IS NULL AND expires_at > ?');
                $claim->execute([$now, $row['invitation_id'], $now]);
                if ($claim->rowCount() !== 1) throw new ApiException(404, 'NOT_FOUND', 'Invitation is invalid or expired');
                $insert = $this->pdo->prepare("INSERT INTO staff_provisionings
                    (invitation_id, organization_id, user_id, state, device_id, device_name, client_type,
                     staff_public_key, provisioning_token_hash, expires_at, created_at, recipient_confirmation, staff_signing_public_key)
                    VALUES (?, ?, ?, 'key-ready', ?, ?, ?, ?, ?, ?, ?, ?, ?)");
                $insert->execute([$invitationId, $row['organization_id'], $row['user_id'], $deviceId, $deviceName,
                    $clientType, $staffPublicKey, $tokenHash, $row['expires_at'], $now, $recipientConfirmation, $staffSigningPublicKey]);
                return $row;
            });
        } catch (PDOException $error) {
            if ($this->isConstraintViolation($error)) throw new ApiException(400, 'INVALID_REQUEST', 'deviceId is already registered');
            throw $error;
        }
        if ($invitation === null) throw new ApiException(409, 'INVALID_REQUEST', 'Staff invitation has conflicting claims');
        $owner = $this->pdo->prepare('SELECT owner_user_id FROM organizations WHERE organization_id = ?');
        $owner->execute([$invitation['organization_id']]);
        $this->respond(['invitationId' => $invitationId, 'organizationId' => $invitation['organization_id'],
            'userId' => $invitation['user_id'], 'ownerUserId' => $owner->fetchColumn(), 'role' => $invitation['role'],
            'deviceId' => $deviceId, 'provisioningToken' => $provisioningToken, 'state' => 'key-ready', 'protocolVersion' => $version,
            'expiresAt' => $invitation['expires_at']], 202);
    }

    private function startDevicePairing(): void
    {
        $device = $this->authenticate();
        $body = $this->body();
        $this->onlyKeys($body, ['mode', 'targetUserId', 'senderPublicKey']);
        $senderPublicKey = $this->p256PublicKey($body['senderPublicKey'] ?? null, 'senderPublicKey');
        $mode = !array_key_exists('mode', $body) || $body['mode'] === 'new-device' ? 'new-device'
            : ($body['mode'] === 'reconnect-current' ? 'reconnect-current' : null);
        if ($mode === null) throw new ApiException(400, 'INVALID_REQUEST', 'mode is invalid');
        $targetUserId = array_key_exists('targetUserId', $body)
            ? Validator::uuid($body['targetUserId'], 'targetUserId') : $device['userId'];
        if ($mode === 'reconnect-current' && $targetUserId !== $device['userId']) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Current-device reconnection cannot target another user');
        }
        if ($targetUserId !== $device['userId'] && $device['role'] !== 'owner') {
            throw new ApiException(404, 'NOT_FOUND', 'User not found');
        }
        $find = $this->pdo->prepare('SELECT organization_id, role, status FROM users WHERE user_id = ?');
        $find->execute([$targetUserId]);
        $target = $find->fetch();
        if (!$target || $target['organization_id'] !== $device['organizationId'] || $target['status'] !== 'active') {
            throw new ApiException(404, 'NOT_FOUND', 'User not found');
        }
        if ($targetUserId !== $device['userId'] && ($target['role'] === 'owner' || $this->hasActiveFullDevice($targetUserId))) {
            throw new ApiException(403, 'FORBIDDEN', 'Use an existing device for staff enrollment');
        }
        $pairingId = Security::uuidV4();
        $pairingCode = Security::secret();
        $now = $this->now();
        $expiresAt = $this->afterMinutes(15);
        $this->expireStaleDevicePairings($targetUserId, $now);
        $targetDeviceId = $mode === 'reconnect-current' ? $device['deviceId'] : null;
        $insert = $this->pdo->prepare("INSERT INTO device_pairings
            (pairing_id, organization_id, user_id, initiated_by_device_id, pairing_mode, target_device_id,
             sender_public_key, code_hash, state, expires_at, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)");
        $insert->execute([$pairingId, $device['organizationId'], $targetUserId, $device['deviceId'], $mode, $targetDeviceId,
            $senderPublicKey, Security::tokenHash($pairingCode), $expiresAt, $now]);
        $this->respond(['pairingId' => $pairingId, 'pairingCode' => $pairingCode,
            'organizationId' => $device['organizationId'], 'userId' => $targetUserId, 'mode' => $mode,
            ...($targetDeviceId === null ? [] : ['targetDeviceId' => $targetDeviceId]),
            ...($targetUserId !== $device['userId'] ? ['recovery' => true] : []),
            'expiresAt' => $expiresAt, 'senderPublicKey' => $senderPublicKey], 201);
    }

    private function expireStaleDevicePairings(string $userId, string $now): void
    {
        $expire = $this->pdo->prepare("UPDATE device_pairings SET state = 'expired', recovery_approval_json = NULL, encrypted_transfer_json = NULL
            WHERE user_id = ? AND state IN ('pending', 'joined', 'approved') AND expires_at <= ?");
        $expire->execute([$userId, $now]);
    }

    private function joinDevicePairing(string $pairingId): void
    {
        $body = $this->body(limit: self::KEYLESS_BODY_LIMIT);
        $this->onlyKeys($body, ['pairingId', 'pairingCode', 'deviceId', 'deviceName', 'clientType', 'newDevicePublicKey',
            'newDeviceSigningPublicKey', 'recipientConfirmation']);
        if (($body['pairingId'] ?? null) !== $pairingId) throw new ApiException(400, 'INVALID_REQUEST', 'pairingId is invalid');
        $pairingCode = Validator::requiredString($body, 'pairingCode', 128);
        $deviceId = Validator::uuid($body['deviceId'] ?? null, 'deviceId');
        $deviceName = Validator::requiredString($body, 'deviceName', 128);
        $clientType = $this->pairingClientType($body['clientType'] ?? null);
        $publicKey = $this->p256PublicKey($body['newDevicePublicKey'] ?? null, 'newDevicePublicKey');
        $signingPublicKey = array_key_exists('newDeviceSigningPublicKey', $body)
            ? $this->base64UrlBytes($body['newDeviceSigningPublicKey'], 32, 'newDeviceSigningPublicKey') : null;
        $recipientConfirmation = $this->base64UrlBytes($body['recipientConfirmation'] ?? null, 32, 'recipientConfirmation');
        $now = $this->now();
        try {
            $conflict = $this->transaction(function () use ($pairingId, $pairingCode, $deviceId, $deviceName,
                $clientType, $publicKey, $signingPublicKey, $recipientConfirmation, $now): bool {
                $row = $this->currentPairing($pairingId, true);
                if (empty($row['sender_public_key']) || !in_array($row['state'], ['pending', 'joined', 'approved'], true) ||
                    !$this->verifyPairingCode($row, $pairingCode)) {
                    throw new ApiException(404, 'NOT_FOUND', 'Pairing request is invalid or expired');
                }
                $reconnect = $row['pairing_mode'] === 'reconnect-current';
                if ($row['state'] !== 'pending') {
                    $sameRequest = ($reconnect ? $row['target_device_id'] : $row['new_device_id']) === $deviceId &&
                        $row['new_device_name'] === $deviceName && $row['client_type'] === $clientType &&
                        $row['new_device_signing_public_key'] === $signingPublicKey &&
                        $row['new_device_public_key'] === $publicKey && $row['recipient_confirmation'] === $recipientConfirmation;
                    if ($sameRequest) return false;
                    $stop = $this->pdo->prepare("UPDATE device_pairings SET state = 'cancelled', new_device_id = NULL,
                        encrypted_transfer_json = NULL, device_token_hash = NULL WHERE pairing_id = ?");
                    $stop->execute([$pairingId]);
                    return true;
                }
                $findDevice = $this->pdo->prepare('SELECT user_id, revoked_at FROM devices WHERE device_id = ?');
                $findDevice->execute([$deviceId]);
                $registered = $findDevice->fetch();
                if ($reconnect) {
                    if ($signingPublicKey !== null || $deviceId !== $row['target_device_id'] || !$registered ||
                        $registered['user_id'] !== $row['user_id'] || $registered['revoked_at'] !== null) {
                        throw new ApiException(400, 'INVALID_REQUEST', 'Reconnect target is not the active registered device');
                    }
                } elseif ($registered) {
                    throw new ApiException(400, 'INVALID_REQUEST', 'deviceId is already registered');
                }
                $update = $this->pdo->prepare("UPDATE device_pairings SET state = 'joined', new_device_id = ?,
                    new_device_name = ?, client_type = ?, new_device_public_key = ?, new_device_signing_public_key = ?,
                    recipient_confirmation = ?, joined_at = ?
                    WHERE pairing_id = ? AND state = 'pending'");
                $update->execute([$reconnect ? null : $deviceId, $deviceName, $clientType, $publicKey,
                    $signingPublicKey, $recipientConfirmation, $now, $pairingId]);
                if ($update->rowCount() !== 1) throw new ApiException(404, 'NOT_FOUND', 'Pairing request is invalid or expired');
                return false;
            });
        } catch (PDOException $error) {
            if ($this->isConstraintViolation($error)) throw new ApiException(400, 'INVALID_REQUEST', 'Device is already pairing');
            throw $error;
        }
        if ($conflict) throw new ApiException(409, 'INVALID_REQUEST', 'Conflicting device pairing requests');
        $row = $this->pairingRow($pairingId, false);
        $this->respond(['pairingId' => $pairingId, 'state' => 'joined', 'expiresAt' => $row['expires_at']], 202);
    }

    private function getDevicePairing(string $pairingId): void
    {
        $device = $this->authenticate();
        $row = $this->currentPairing($pairingId, false);
        if (!$row || !$this->mayManagePairing($device, $row)) throw new ApiException(404, 'NOT_FOUND', 'Pairing request not found');
        $this->respond($this->serializePairing($row));
    }

    private function approveDevicePairing(string $pairingId): void
    {
        $device = $this->authenticate();
        $body = $this->body();
        $this->onlyKeys($body, ['approverPublicKey', 'encryptedTransfer', 'deviceTokenHash', 'recipientConfirmation', 'senderConfirmation',
            'deviceCertificate', 'recoveryApproval']);
        $recovery = null;
        if (array_key_exists('recoveryApproval', $body)) {
            $proof = Validator::object($body['recoveryApproval']);
            $this->onlyKeys($proof, ['expiresAt', 'signature', 'sharedSpace']);
            $shared = Validator::object($proof['sharedSpace'] ?? null);
            $this->onlyKeys($shared, ['id', 'revision']);
            $recovery = [
                'expiresAt' => $this->unsignedSafeIntegerValue($proof['expiresAt'] ?? null, 'recoveryApproval.expiresAt', 1),
                'signature' => $this->base64UrlBytes($proof['signature'] ?? null, 64, 'recoveryApproval.signature'),
                'sharedSpace' => [
                    'id' => Validator::uuid($shared['id'] ?? null, 'recoveryApproval.sharedSpace.id'),
                    'revision' => $this->unsignedSafeIntegerValue($shared['revision'] ?? null, 'recoveryApproval.sharedSpace.revision', 1),
                ],
            ];
        }
        $recoveryJson = $recovery === null ? null : json_encode($recovery, JSON_THROW_ON_ERROR);
        $recipientConfirmation = $this->base64UrlBytes($body['recipientConfirmation'] ?? null, 32, 'recipientConfirmation');
        $senderConfirmation = $this->base64UrlBytes($body['senderConfirmation'] ?? null, 32, 'senderConfirmation');
        $approverPublicKey = $this->p256PublicKey($body['approverPublicKey'] ?? null, 'approverPublicKey');
        $deviceTokenHash = $this->base64UrlBytes($body['deviceTokenHash'] ?? null, 32, 'deviceTokenHash');
        $certificateJson = null;
        if (array_key_exists('deviceCertificate', $body)) {
            $certificate = Validator::object($body['deviceCertificate']);
            $this->onlyKeys($certificate, ['issuerSigningGeneration', 'signature']);
            $certificateJson = json_encode([
                'issuerSigningGeneration' => $this->unsignedSafeIntegerValue($certificate['issuerSigningGeneration'] ?? null,
                    'issuerSigningGeneration', 1),
                'signature' => $this->base64UrlBytes($certificate['signature'] ?? null, 64, 'signature'),
            ], JSON_THROW_ON_ERROR);
        }
        $tokenHashBytes = Security::decodeBase64Url($deviceTokenHash);
        if ($tokenHashBytes === null) throw new ApiException(400, 'INVALID_REQUEST', 'deviceTokenHash is invalid');
        $approvedAt = $this->now();
        $expiresAt = '';
        try {
            $this->transaction(function () use ($pairingId, $device, $body, $approverPublicKey,
                $tokenHashBytes, $recipientConfirmation, $senderConfirmation, $certificateJson, $approvedAt,
                $recovery, $recoveryJson, &$expiresAt): void {
                $this->lockPairingUser($pairingId);
                $row = $this->currentPairing($pairingId, true);
                if (empty($row['sender_public_key']) || !in_array($row['state'], ['joined', 'approved'], true) ||
                    !$this->mayManagePairing($device, $row)) {
                    throw new ApiException(404, 'NOT_FOUND', 'Pairing request not found');
                }
                $this->validatePairingRecovery($row, $recovery);
                if ($row['sender_public_key'] !== $approverPublicKey || $row['recipient_confirmation'] !== $recipientConfirmation) {
                    throw new ApiException(409, 'INVALID_REQUEST', 'Pairing confirmation changed');
                }
                if ($certificateJson !== null && ($row['pairing_mode'] !== 'new-device' || $row['new_device_signing_public_key'] === null)) {
                    throw new ApiException(400, 'INVALID_REQUEST', 'Pairing does not have an enrolled signing key');
                }
                $encryptedJson = $this->encryptedTransferJson($body['encryptedTransfer'] ?? null,
                    $approverPublicKey, (string)$row['new_device_public_key']);
                $existing = $this->pdo->prepare('SELECT device_id FROM devices WHERE token_hash = ?');
                $existing->execute([$tokenHashBytes]);
                $existingDeviceId = $existing->fetchColumn();
                if ($row['pairing_mode'] === 'reconnect-current') {
                    if ($existingDeviceId !== $row['target_device_id']) {
                        throw new ApiException(400, 'INVALID_REQUEST', 'Reconnect token does not belong to the target device');
                    }
                } elseif ($existingDeviceId !== false) {
                    throw new ApiException(400, 'INVALID_REQUEST', 'Device token is already registered');
                }
                // Reconnects reuse the registered token without storing another copy of its unique hash.
                $pairingTokenHash = $row['pairing_mode'] === 'reconnect-current' ? null : $tokenHashBytes;
                if ($row['state'] === 'approved') {
                    if ($row['encrypted_transfer_json'] !== $encryptedJson || $row['sender_confirmation'] !== $senderConfirmation ||
                        $row['device_certificate_json'] !== $certificateJson || $row['recovery_approval_json'] !== $recoveryJson ||
                        ($pairingTokenHash !== null && !hash_equals((string)$row['device_token_hash'], $pairingTokenHash))) {
                        throw new ApiException(409, 'INVALID_REQUEST', 'Pairing approval changed');
                    }
                    $expiresAt = (string)$row['expires_at'];
                    return;
                }
                $update = $this->pdo->prepare("UPDATE device_pairings SET state = 'approved', approver_public_key = ?,
                    encrypted_transfer_json = ?, device_token_hash = ?, sender_confirmation = ?, device_certificate_json = ?,
                    recovery_approval_json = ?, approved_at = ? WHERE pairing_id = ? AND state = 'joined'");
                $update->execute([$approverPublicKey, $encryptedJson, $pairingTokenHash, $senderConfirmation,
                    $certificateJson, $recoveryJson, $approvedAt, $pairingId]);
                if ($update->rowCount() !== 1) throw new ApiException(409, 'INVALID_REQUEST', 'Pairing state changed');
                $expiresAt = (string)$row['expires_at'];
            });
        } catch (PDOException $error) {
            if ($this->isConstraintViolation($error)) throw new ApiException(400, 'INVALID_REQUEST', 'Device token is already registered');
            throw $error;
        }
        $this->respond(['pairingId' => $pairingId, 'state' => 'approved', 'expiresAt' => $expiresAt]);
    }

    private function completeDevicePairing(string $pairingId): void
    {
        $body = $this->body(limit: self::KEYLESS_BODY_LIMIT);
        $this->onlyKeys($body, ['pairingCode']);
        $pairingCode = Validator::requiredString($body, 'pairingCode', 128);
        $row = $this->currentPairing($pairingId, false);
        if (!empty($row['sender_public_key']) && $row['state'] === 'cancelled' && $this->verifyPairingCode($row, $pairingCode)) {
            throw new ApiException(409, 'INVALID_REQUEST', 'Pairing request was cancelled');
        }
        if (empty($row['sender_confirmation']) || $row['state'] !== 'approved' || !$this->verifyPairingCode($row, $pairingCode)) {
            throw new ApiException(404, 'NOT_FOUND', 'Pairing request is invalid or expired');
        }
        $recovery = $this->storedPairingRecovery($row);
        $this->validatePairingRecovery($row, $recovery);
        $this->respond(['pairingId' => $pairingId, 'state' => 'approved',
            ...($recovery === null ? [] : ['recovery' => true, 'recoverySharedSpace' => $recovery['sharedSpace']]),
            'senderConfirmation' => $row['sender_confirmation'], 'encryptedTransfer' => $this->decodeStoredJson((string)$row['encrypted_transfer_json']),
            'approverPublicKey' => $row['approver_public_key'], 'newDevicePublicKey' => $row['new_device_public_key'],
            'expiresAt' => $row['expires_at']]);
    }

    private function acknowledgeDevicePairing(string $pairingId): void
    {
        $body = $this->body(limit: self::KEYLESS_BODY_LIMIT);
        $this->onlyKeys($body, ['pairingCode']);
        $pairingCode = Validator::requiredString($body, 'pairingCode', 128);
        $authorization = $this->header('Authorization') ?? '';
        $deviceToken = str_starts_with($authorization, 'Pairing ') ? substr($authorization, 8) : '';
        try {
            $this->base64UrlBytes($deviceToken, 32, 'deviceToken');
        } catch (ApiException) {
            throw new ApiException(404, 'NOT_FOUND', 'Pairing request is invalid or expired');
        }
        $deviceId = '';
        try {
            $this->transaction(function () use ($pairingId, $pairingCode, $deviceToken, &$deviceId): void {
                $this->lockPairingUser($pairingId);
                $row = $this->currentPairing($pairingId, true);
                if (empty($row['sender_confirmation']) || !$this->verifyPairingCode($row, $pairingCode)) {
                    throw new ApiException(404, 'NOT_FOUND', 'Pairing request is invalid or expired');
                }
                $reconnect = $row['pairing_mode'] === 'reconnect-current';
                $alreadyCompleted = $row['state'] === 'completed';
                if (!$alreadyCompleted && $row['state'] !== 'approved') {
                    throw new ApiException(404, 'NOT_FOUND', 'Pairing request is invalid or expired');
                }
                if (!$alreadyCompleted) $this->validatePairingRecovery($row, $this->storedPairingRecovery($row));
                $deviceId = (string)($reconnect ? $row['target_device_id'] : $row['new_device_id']);
                if ($reconnect || $alreadyCompleted) {
                    $existing = $this->pdo->prepare('SELECT user_id, token_hash, revoked_at FROM devices WHERE device_id = ?');
                    $existing->execute([$deviceId]);
                    $target = $existing->fetch();
                    if (!$target || $target['user_id'] !== $row['user_id'] || $target['revoked_at'] !== null ||
                        !Security::safeHashEquals(Security::tokenHash($deviceToken), (string)$target['token_hash']) ||
                        ($reconnect && ($row['new_device_id'] !== null || $row['device_token_hash'] !== null))) {
                        throw new ApiException(404, 'NOT_FOUND', 'Pairing request is invalid or expired');
                    }
                    if ($alreadyCompleted) return;
                } elseif (!Security::safeHashEquals(Security::tokenHash($deviceToken), (string)$row['device_token_hash'])) {
                    throw new ApiException(404, 'NOT_FOUND', 'Pairing request is invalid or expired');
                }
                $completedAt = $this->now();
                if (!$reconnect) {
                    $insert = $this->pdo->prepare('INSERT INTO devices
                        (device_id, user_id, token_hash, name, client_type, created_at) VALUES (?, ?, ?, ?, ?, ?)');
                    $insert->execute([$deviceId, $row['user_id'], $row['device_token_hash'], $row['new_device_name'],
                        $row['client_type'], $completedAt]);
                }
                $update = $this->pdo->prepare("UPDATE device_pairings SET state = 'completed', completed_at = ?,
                    encrypted_transfer_json = CASE WHEN recovery_approval_json IS NOT NULL THEN NULL ELSE encrypted_transfer_json END
                    WHERE pairing_id = ? AND state = 'approved'");
                $update->execute([$completedAt, $pairingId]);
                if ($update->rowCount() !== 1) throw new ApiException(409, 'INVALID_REQUEST', 'Pairing state changed');
            });
        } catch (PDOException $error) {
            if ($this->isConstraintViolation($error)) throw new ApiException(400, 'INVALID_REQUEST', 'Device is already registered');
            throw $error;
        }
        $this->respond(['pairingId' => $pairingId, 'state' => 'completed', 'deviceId' => $deviceId], 201);
    }

    private function cancelDevicePairing(string $pairingId): void
    {
        $device = $this->authenticate();
        $row = $this->currentPairing($pairingId, false);
        if (!$row || !$this->mayManagePairing($device, $row) ||
            !in_array($row['state'], ['pending', 'joined', 'approved'], true)) {
            throw new ApiException(404, 'NOT_FOUND', 'Pairing request not found');
        }
        $update = $this->pdo->prepare("UPDATE device_pairings SET state = 'cancelled', recovery_approval_json = NULL, encrypted_transfer_json = NULL
            WHERE pairing_id = ? AND state IN ('pending', 'joined', 'approved')");
        $update->execute([$pairingId]);
        if ($update->rowCount() !== 1) throw new ApiException(409, 'INVALID_REQUEST', 'Pairing state changed');
        $this->respond(null, 204);
    }

    private function putDeviceSigningKey(string $targetId): void
    {
        $device = $this->authenticate();
        if ($targetId !== $device['deviceId']) throw new ApiException(404, 'NOT_FOUND', 'Device not found');
        $body = $this->body();
        $this->onlyKeys($body, ['operation_id', 'signing_key_id', 'key_generation', 'algorithm',
            'public_key_base64url', 'minimum_unlock_epoch']);
        $operationId = Validator::uuid($body['operation_id'] ?? null, 'operation_id');
        $signingKeyId = $body['signing_key_id'] ?? null;
        if (!is_string($signingKeyId) || preg_match('/^[a-z0-9-]{1,64}$/D', $signingKeyId) !== 1) {
            throw new ApiException(400, 'INVALID_REQUEST', 'signing_key_id is invalid');
        }
        $keyGeneration = $this->unsignedSafeIntegerValue($body['key_generation'] ?? null, 'key_generation', 1);
        if (($body['algorithm'] ?? null) !== 'Ed25519') {
            throw new ApiException(400, 'INVALID_REQUEST', 'algorithm is invalid');
        }
        $publicKey = $this->base64UrlBytes($body['public_key_base64url'] ?? null, 32, 'public_key_base64url');
        $minimumEpoch = $this->unsignedSafeIntegerValue($body['minimum_unlock_epoch'] ?? null, 'minimum_unlock_epoch');
        $expectedRevision = $this->requiredIfMatchRevision('signing registry revision');
        $result = $this->transaction(function () use ($device, $targetId, $operationId, $signingKeyId,
            $keyGeneration, $publicKey, $minimumEpoch, $expectedRevision): array {
            $head = $this->database->lockRevocationHistoryHead($device['organizationId']);
            $target = $this->currentSigningDevice($device, $targetId);
            $state = $this->revocationState($device['userId']);
            $currentQuery = $this->pdo->prepare('SELECT * FROM device_signing_keys WHERE device_id = ? FOR UPDATE');
            $currentQuery->execute([$targetId]);
            $current = $currentQuery->fetch() ?: null;
            if ($current) {
                $this->assertSigningKeyRow($current, $device);
                if ((int)$current['registry_revision'] > (int)$state['revision'] ||
                    (int)$current['minimum_unlock_epoch'] > (int)$state['minimum_epoch']) {
                    throw new ApiException(503, 'INCOMPATIBLE_CLIENT', 'Signing registry state is inconsistent');
                }
            }
            $revokedQuery = $this->pdo->prepare('SELECT * FROM signing_key_revocations
                WHERE user_id = ? AND signing_key_id = ? FOR UPDATE');
            $revokedQuery->execute([$device['userId'], $signingKeyId]);
            $revoked = $revokedQuery->fetch();
            if ($revoked) {
                $this->assertRevocationRow($revoked, $device['organizationId'], $device['userId']);
                if ($current && $current['signing_key_id'] === $signingKeyId) {
                    throw new ApiException(503, 'INCOMPATIBLE_CLIENT', 'Current signing key is revoked');
                }
                throw new ApiException(409, 'REVISION_CONFLICT', 'Signing key is revoked');
            }

            if ($current && $current['operation_id'] === $operationId) {
                $same = $current['signing_key_id'] === $signingKeyId &&
                    (int)$current['key_generation'] === $keyGeneration && $current['algorithm'] === 'Ed25519' &&
                    $current['public_key_base64url'] === $publicKey &&
                    (int)$current['minimum_unlock_epoch'] === $minimumEpoch;
                if (!$same) throw new ApiException(409, 'REVISION_CONFLICT', 'Signing operation is already bound');
                return $this->signingRegistrationResult($state, $current);
            }
            if ((int)$state['revision'] !== $expectedRevision) {
                throw new ApiException(409, 'REVISION_CONFLICT', 'Signing registry has a newer revision', (int)$state['revision']);
            }
            // The unlock epoch is counted on each device, so its minimum belongs to that device. Comparing a new
            // device's epoch with another device's minimum refused every second device of a user (2026-12-03).
            if ($current && $minimumEpoch < (int)$current['minimum_unlock_epoch']) {
                throw new ApiException(409, 'REVISION_CONFLICT', 'Signing minimum epoch is below this device minimum');
            }
            $rotating = $current && $signingKeyId !== $current['signing_key_id'];
            if ($rotating && $head !== null) {
                throw new ApiException(409, 'SIGNED_KEY_RECOVERY_REQUIRED',
                    'A trusted signing key can only be replaced through verified recovery or enrollment');
            }
            if ($rotating && $keyGeneration !== (int)$current['key_generation'] + 1) {
                throw new ApiException(409, 'REVISION_CONFLICT', 'Signing key rotation is not monotonic');
            }
            if ($current && !$rotating && ($keyGeneration !== (int)$current['key_generation'] ||
                $publicKey !== $current['public_key_base64url'] ||
                $minimumEpoch <= (int)$current['minimum_unlock_epoch'])) {
                throw new ApiException(409, 'REVISION_CONFLICT', 'Signing minimum epoch update is not monotonic');
            }
            if (!$current && $keyGeneration !== 1) {
                throw new ApiException(409, 'REVISION_CONFLICT', 'Initial signing key generation must be 1');
            }
            $operationQuery = $this->pdo->prepare('SELECT device_id FROM device_signing_keys WHERE operation_id = ? FOR UPDATE');
            $operationQuery->execute([$operationId]);
            if ($operationQuery->fetch()) throw new ApiException(409, 'REVISION_CONFLICT', 'Signing operation is already bound');
            $keyQuery = $this->pdo->prepare('SELECT device_id FROM device_signing_keys WHERE signing_key_id = ? FOR UPDATE');
            $keyQuery->execute([$signingKeyId]);
            $boundKey = $keyQuery->fetch();
            if ($boundKey && $boundKey['device_id'] !== $targetId) {
                throw new ApiException(409, 'REVISION_CONFLICT', 'Signing key is already bound');
            }
            $nextRevision = $expectedRevision + 1;
            $now = $this->now();
            if ($rotating) $this->recordSigningKeyRevocation($current, $device, $nextRevision, $minimumEpoch, $now);
            $createdAt = $current ? (string)$current['created_at'] : $now;
            $rowHash = $this->signingKeyRowHash($device['organizationId'], $device['userId'], $targetId,
                $signingKeyId, $keyGeneration, $publicKey, $minimumEpoch, $nextRevision, $operationId, $createdAt, $now);
            if ($current) {
                $write = $this->pdo->prepare("UPDATE device_signing_keys SET signing_key_id = ?, key_generation = ?,
                    algorithm = 'Ed25519', public_key_base64url = ?, minimum_unlock_epoch = ?, registry_revision = ?,
                    operation_id = ?, updated_at = ?, row_sha256 = ? WHERE device_id = ? AND row_sha256 = ?");
                $write->execute([$signingKeyId, $keyGeneration, $publicKey, $minimumEpoch, $nextRevision,
                    $operationId, $now, $rowHash, $targetId, $current['row_sha256']]);
            } else {
                $write = $this->pdo->prepare("INSERT INTO device_signing_keys
                    (organization_id, user_id, device_id, signing_key_id, key_generation, algorithm,
                    public_key_base64url, minimum_unlock_epoch, registry_revision, operation_id, created_at, updated_at, row_sha256)
                    VALUES (?, ?, ?, ?, ?, 'Ed25519', ?, ?, ?, ?, ?, ?, ?)");
                $write->execute([$device['organizationId'], $device['userId'], $targetId, $signingKeyId,
                    $keyGeneration, $publicKey, $minimumEpoch, $nextRevision, $operationId, $createdAt, $now, $rowHash]);
            }
            if ($write->rowCount() !== 1) throw new ApiException(409, 'REVISION_CONFLICT', 'Signing key changed');
            // The user-wide value stays a high-water mark over all devices so it never moves backwards.
            $this->advanceRevocationState($device['userId'], $state, max((int)$state['minimum_epoch'], $minimumEpoch), $now);
            $stored = $this->pdo->prepare('SELECT * FROM device_signing_keys WHERE device_id = ?');
            $stored->execute([$targetId]);
            $row = $stored->fetch();
            if (!$row) throw new ApiException(503, 'INCOMPATIBLE_CLIENT', 'Signing registry is unavailable');
            $this->assertSigningKeyRow($row, $device);
            return $this->signingRegistrationResult(['revision' => $nextRevision], $row);
        });
        $this->respond($result);
    }

    private function putVaultRecipientKey(string $targetId): void
    {
        $device = $this->authenticate();
        if ($targetId !== $device['deviceId']) throw new ApiException(404, 'NOT_FOUND', 'Device not found');
        $body = $this->body();
        $this->onlyKeys($body, ['claim', 'signature']);
        $claim = $body['claim'] ?? null;
        if (!is_object($claim)) throw new ApiException(400, 'INVALID_REQUEST', 'Recipient key claim is required');
        $claim = get_object_vars($claim);
        $this->onlyKeys($claim, ['organizationId', 'userId', 'deviceId', 'signingKeyId', 'signingGeneration',
            'recipientGeneration', 'recipientPublicKey']);
        $signature = $body['signature'] ?? null;
        $result = $this->transaction(function () use ($device, $targetId, $claim, $signature): array {
            $target = $this->currentSigningDevice($device, $targetId);
            if ($target['status'] !== 'active') throw new ApiException(403, 'FORBIDDEN', 'Active user is required');
            $state = $this->revocationState($device['userId']);
            $read = $this->pdo->prepare('SELECT * FROM device_signing_keys WHERE device_id = ? FOR UPDATE');
            $read->execute([$targetId]);
            $signingKey = $read->fetch();
            if (!$signingKey) throw new ApiException(403, 'FORBIDDEN', 'Confirmed signing key is required');
            $this->assertSigningKeyRow($signingKey, $device);
            if ((int)$signingKey['registry_revision'] > (int)$state['revision'] ||
                (int)$signingKey['minimum_unlock_epoch'] > (int)$state['minimum_epoch']) {
                throw new ApiException(503, 'INCOMPATIBLE_CLIENT', 'Signing registry state is inconsistent');
            }
            $revoked = $this->pdo->prepare('SELECT signing_key_id FROM signing_key_revocations
                WHERE user_id = ? AND signing_key_id = ? FOR UPDATE');
            $revoked->execute([$device['userId'], $signingKey['signing_key_id']]);
            if ($revoked->fetch()) throw new ApiException(403, 'FORBIDDEN', 'Signing key is revoked');

            if ((int)$signingKey['key_generation'] !== 1 ||
                $this->confirmedRecipientSigningKey($device) !== $signingKey['public_key_base64url']) {
                throw new ApiException(403, 'FORBIDDEN', 'Confirmed signing key is required');
            }
            $trusted = [
                'organizationId' => $device['organizationId'], 'userId' => $device['userId'], 'deviceId' => $targetId,
                'signingKeyId' => $signingKey['signing_key_id'], 'signingGeneration' => (int)$signingKey['key_generation'],
                'signingPublicKey' => $signingKey['public_key_base64url'],
            ];
            if (!VaultRecipientKeyProof::verify($claim, $signature, $trusted)) {
                throw new ApiException(400, 'INVALID_REQUEST', 'Recipient key proof is invalid');
            }

            $read = $this->pdo->prepare('SELECT * FROM vault_recipient_keys WHERE device_id = ? FOR UPDATE');
            $read->execute([$targetId]);
            $current = $read->fetch();
            $generation = $claim['recipientGeneration'];
            if ($current && ($current['organization_id'] !== $device['organizationId'] ||
                $current['user_id'] !== $device['userId'])) {
                throw new ApiException(503, 'INCOMPATIBLE_CLIENT', 'Recipient key binding is inconsistent');
            }
            if ($current && (int)$current['recipient_generation'] === $generation &&
                $current['recipient_public_key'] === $claim['recipientPublicKey'] &&
                $current['signing_key_id'] === $trusted['signingKeyId'] &&
                (int)$current['signing_generation'] === $trusted['signingGeneration']) {
                return ['recipientGeneration' => $generation];
            }
            if ($generation !== ($current ? (int)$current['recipient_generation'] + 1 : 1) ||
                ($current && $current['recipient_public_key'] === $claim['recipientPublicKey'])) {
                throw new ApiException(409, 'REVISION_CONFLICT', 'Recipient key generation does not follow the current key');
            }
            if ($current) {
                $write = $this->pdo->prepare('UPDATE vault_recipient_keys SET signing_key_id = ?, signing_generation = ?,
                    recipient_generation = ?, recipient_public_key = ?, signature = ? WHERE device_id = ?');
                $write->execute([$trusted['signingKeyId'], $trusted['signingGeneration'], $generation,
                    $claim['recipientPublicKey'], $signature, $targetId]);
            } else {
                $write = $this->pdo->prepare('INSERT INTO vault_recipient_keys (device_id, user_id, organization_id,
                    signing_key_id, signing_generation, recipient_generation, recipient_public_key, signature)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
                $write->execute([$targetId, $device['userId'], $device['organizationId'], $trusted['signingKeyId'],
                    $trusted['signingGeneration'], $generation, $claim['recipientPublicKey'], $signature]);
            }
            return ['recipientGeneration' => $generation];
        });
        $this->respond($result);
    }

    private function activeOwnerSigningRoot(): \PDOStatement
    {
        return $this->pdo->prepare("SELECT r.public_key_base64url, r.signing_key_id, r.key_generation FROM owner_signing_roots r
            JOIN organizations o ON o.organization_id = r.organization_id AND o.owner_user_id = r.user_id
            JOIN users u ON u.user_id = r.user_id AND u.organization_id = r.organization_id
            JOIN devices d ON d.device_id = r.device_id AND d.user_id = r.user_id
            JOIN device_signing_keys k ON k.device_id = r.device_id AND k.organization_id = r.organization_id
                AND k.user_id = r.user_id AND k.signing_key_id = r.signing_key_id AND k.key_generation = r.key_generation
                AND BINARY k.public_key_base64url = BINARY r.public_key_base64url
            LEFT JOIN signing_key_revocations v ON v.user_id = k.user_id AND v.signing_key_id = k.signing_key_id
            WHERE r.organization_id = ? AND r.user_id = ? AND r.device_id = ? AND r.key_generation = 1
                AND u.role = 'owner' AND u.status = 'active' AND d.scope = 'full' AND d.revoked_at IS NULL
                AND v.signing_key_id IS NULL FOR UPDATE");
    }

    private function confirmedRecipientSigningKey(array $device): ?string
    {
        $ownerRoot = $this->activeOwnerSigningRoot();
        $root = $this->pdo->prepare("SELECT p.staff_signing_public_key FROM staff_provisionings p
            JOIN invitations i ON i.invitation_id = p.invitation_id
            WHERE p.organization_id = ? AND p.user_id = ? AND p.device_id = ? AND p.state = 'activated'
                AND i.staff_protocol_version = 2 AND p.activated_at IS NOT NULL
                AND p.recipient_confirmation IS NOT NULL AND p.sender_confirmation IS NOT NULL FOR UPDATE");
        $recovery = $this->pdo->prepare("SELECT p.new_device_signing_public_key FROM device_pairings p
            JOIN devices d ON d.device_id = p.new_device_id AND d.user_id = p.user_id
            WHERE p.organization_id = ? AND p.user_id = ? AND p.new_device_id = ?
                AND p.pairing_mode = 'new-device' AND p.state = 'completed' AND p.completed_at IS NOT NULL
                AND p.recovery_approval_json IS NOT NULL AND p.recipient_confirmation IS NOT NULL
                AND p.sender_confirmation IS NOT NULL AND d.scope = 'full' AND d.revoked_at IS NULL FOR UPDATE");
        $parent = $this->pdo->prepare("SELECT p.pairing_id, p.initiated_by_device_id, p.new_device_signing_public_key,
                p.device_certificate_json FROM device_pairings p
            JOIN devices issuer ON issuer.device_id = p.initiated_by_device_id AND issuer.user_id = p.user_id
            WHERE p.organization_id = ? AND p.user_id = ? AND p.new_device_id = ?
                AND p.pairing_mode = 'new-device' AND p.state = 'completed' AND p.completed_at IS NOT NULL
                AND p.recipient_confirmation IS NOT NULL AND p.sender_confirmation IS NOT NULL
                AND issuer.scope = 'full' AND issuer.revoked_at IS NULL FOR UPDATE");
        $issuerState = $this->pdo->prepare("SELECT k.*, r.signing_key_id AS revoked_signing_key_id
            FROM device_signing_keys k LEFT JOIN signing_key_revocations r
                ON r.user_id = k.user_id AND r.signing_key_id = k.signing_key_id
            WHERE k.device_id = ? FOR UPDATE");
        $organizationId = $device['organizationId'];
        $userId = $device['userId'];
        $visited = [];
        $confirm = function (string $deviceId) use (&$confirm, &$visited, $ownerRoot, $root, $recovery, $parent, $issuerState,
            $organizationId, $userId): ?string {
            if (count($visited) > 32 || isset($visited[$deviceId])) return null;
            $visited[$deviceId] = true;
            $ownerRoot->execute([$organizationId, $userId, $deviceId]);
            $owner = $ownerRoot->fetchColumn();
            if (is_string($owner) && strlen(Security::decodeBase64Url($owner) ?? '') === 32) return $owner;
            $root->execute([$organizationId, $userId, $deviceId]);
            $initial = $root->fetchColumn();
            if (is_string($initial) && strlen(Security::decodeBase64Url($initial) ?? '') === 32) return $initial;

            // The completion transaction validates the Owner proof and consumes it when it installs this device.
            $recovery->execute([$organizationId, $userId, $deviceId]);
            $recovered = $recovery->fetchColumn();
            if (is_string($recovered) && strlen(Security::decodeBase64Url($recovered) ?? '') === 32) return $recovered;

            $parent->execute([$organizationId, $userId, $deviceId]);
            $entry = $parent->fetch();
            if (!$entry) return null;
            $issuerId = (string)$entry['initiated_by_device_id'];
            $issuer = $confirm($issuerId);
            if ($issuer === null) return null;
            $issuerState->execute([$issuerId]);
            $state = $issuerState->fetch();
            if ($state) {
                $this->assertSigningKeyRow($state, ['organizationId' => $organizationId, 'userId' => $userId, 'deviceId' => $issuerId]);
                if ($state['revoked_signing_key_id'] !== null || (int)$state['key_generation'] !== 1 ||
                    $state['public_key_base64url'] !== $issuer) return null;
            }
            return VaultRecipientKeyProof::verifyPairingCertificate($organizationId, $userId, $deviceId, $entry, $issuer);
        };
        return $confirm($device['deviceId']);
    }

    private function getDeviceSigningState(): void
    {
        $device = $this->authenticate();
        if ($device['scope'] !== 'full') throw new ApiException(403, 'FORBIDDEN', 'Full device scope is required');
        $result = $this->transaction(function () use ($device): array {
            $devices = $this->pdo->prepare('SELECT d.device_id, d.user_id, d.scope, d.revoked_at, u.organization_id
                FROM devices d JOIN users u ON u.user_id = d.user_id
                WHERE d.user_id = ? ORDER BY d.device_id FOR UPDATE');
            $devices->execute([$device['userId']]);
            $current = null;
            $revokedDeviceIds = [];
            foreach ($devices->fetchAll() as $row) {
                if ($row['revoked_at'] !== null) $revokedDeviceIds[] = (string)$row['device_id'];
                if ($row['device_id'] === $device['deviceId']) $current = $row;
            }
            if (!$current || $current['revoked_at'] !== null || $current['scope'] !== 'full' ||
                $current['organization_id'] !== $device['organizationId']) {
                throw new ApiException(503, 'INCOMPATIBLE_CLIENT', 'Current signing device is unavailable');
            }
            $state = $this->revocationState($device['userId']);
            $keyQuery = $this->pdo->prepare('SELECT * FROM device_signing_keys WHERE device_id = ? FOR UPDATE');
            $keyQuery->execute([$device['deviceId']]);
            $key = $keyQuery->fetch();
            if (!$key) throw new ApiException(503, 'INCOMPATIBLE_CLIENT', 'Active signing key is unavailable');
            $this->assertSigningKeyRow($key, $device);
            if ((int)$key['minimum_unlock_epoch'] > (int)$state['minimum_epoch'] ||
                (int)$key['registry_revision'] > (int)$state['revision']) {
                throw new ApiException(503, 'INCOMPATIBLE_CLIENT', 'Signing registry state is inconsistent');
            }
            $revocations = $this->pdo->prepare('SELECT * FROM signing_key_revocations
                WHERE user_id = ? ORDER BY signing_key_id FOR UPDATE');
            $revocations->execute([$device['userId']]);
            $revokedKeyIds = [];
            foreach ($revocations->fetchAll() as $row) {
                $this->assertRevocationRow($row, $device['organizationId'], $device['userId']);
                $revokedKeyIds[] = (string)$row['signing_key_id'];
            }
            if (in_array((string)$key['signing_key_id'], $revokedKeyIds, true)) {
                throw new ApiException(503, 'INCOMPATIBLE_CLIENT', 'Active signing key is revoked');
            }
            $currentDevice = ['organization_id' => $device['organizationId'], 'user_id' => $device['userId'],
                'device_id' => $device['deviceId']];
            $activeKey = $this->signingKeyProjection($key);
            $projection = ['revision' => (int)$state['revision'], 'current_device' => $currentDevice,
                'active_signing_key' => $activeKey, 'minimum_unlock_epoch' => (int)$key['minimum_unlock_epoch'],
                'revoked_device_ids' => $revokedDeviceIds, 'revoked_signing_key_ids' => $revokedKeyIds];
            $projection['snapshot_sha256'] = $this->rowHash(['signing_state', 1, $projection]);
            return $projection;
        });
        $this->respond($result);
    }

    private function ownerRecoveryState(array $candidate, ?array $head): ?array
    {
        if ($candidate['role'] !== 'owner' || $head === null) return null;
        $org = $candidate['organizationId'];
        $root = $this->pdo->prepare('SELECT r.signing_key_id, r.public_key_base64url FROM owner_signing_roots r
            JOIN organizations o ON o.organization_id = r.organization_id AND o.owner_user_id = r.user_id
            WHERE r.organization_id = ? AND r.user_id = ? AND r.device_id = ?');
        $root->execute([$org, $candidate['userId'], $candidate['deviceId']]);
        $old = $root->fetch();
        $registration = $this->pdo->prepare("SELECT JSON_UNQUOTE(JSON_EXTRACT(payload_json, '$[13][0]'))
            FROM revocation_history WHERE organization_id = ? AND JSON_UNQUOTE(JSON_EXTRACT(payload_json, '$[9]')) = 'owner-recovery-key'
                AND JSON_UNQUOTE(JSON_EXTRACT(payload_json, '$[5]')) = ?
                AND revision > COALESCE((SELECT MAX(revision) FROM revocation_history
                    WHERE organization_id = ? AND JSON_UNQUOTE(JSON_EXTRACT(payload_json, '$[9]')) = 'owner-transfer'), 0)
            ORDER BY revision DESC LIMIT 1");
        $registration->execute([$org, $candidate['userId'], $org]);
        $recoveryKey = $registration->fetchColumn();
        if (!$old || !is_string($recoveryKey) || strlen(Security::decodeBase64Url($recoveryKey) ?? '') !== 32) return null;
        return [
            'previousDeviceId' => $candidate['deviceId'], 'previousSigningKeyId' => $old['signing_key_id'],
            'previousPublicKey' => $old['public_key_base64url'], 'recoveryPublicKey' => $recoveryKey,
            'previousRevision' => $head['revision'], 'previousHash' => $head['hash'],
        ];
    }

    private function ownerRecoveryChallenge(): void
    {
        $candidate = $this->authenticateRecoveryCandidate();
        $state = $this->transaction(function () use ($candidate): ?array {
            $head = $this->database->lockRevocationHistoryHead($candidate['organizationId']);
            return $this->ownerRecoveryState($candidate, $head);
        });
        header('Cache-Control: no-store');
        $this->respond(['ownerRecovery' => $state]);
    }

    private function applyOwnerRecovery(array $candidate, string $deviceId, array $head, mixed $value): void
    {
        $proof = Validator::object($value);
        $this->onlyKeys($proof, ['signingKeyId', 'publicKey', 'previousRevision', 'previousHash', 'signature']);
        $keyId = Validator::uuid($proof['signingKeyId'] ?? null, 'signingKeyId');
        $publicKey = $this->base64UrlBytes($proof['publicKey'] ?? null, 32, 'publicKey');
        $signature = $this->base64UrlBytes($proof['signature'] ?? null, 64, 'signature');
        $state = $this->ownerRecoveryState($candidate, $head);
        if ($state === null || $keyId === $state['previousSigningKeyId'] ||
            $publicKey === $state['previousPublicKey'] || $publicKey === $state['recoveryPublicKey']) {
            throw new ApiException(403, 'FORBIDDEN', 'Owner recovery authority is not verified');
        }
        if (($proof['previousRevision'] ?? null) !== $head['revision'] || ($proof['previousHash'] ?? null) !== $head['hash']) {
            throw new ApiException(409, 'REVISION_CONFLICT', 'Revocation history changed', $head['revision']);
        }
        $org = $candidate['organizationId'];
        $previousSigningKeyId = $state['previousSigningKeyId'];
        $payload = json_encode([
            'key-vault/revocation-history/v1', $org, $head['revision'], $head['hash'], $head['revision'] + 1,
            $candidate['userId'], $candidate['deviceId'], $previousSigningKeyId, 'owner', 'owner-recover', $candidate['userId'],
            [$candidate['deviceId']], [$previousSigningKeyId], [$deviceId, $keyId, $publicKey],
        ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $this->database->appendRevocationHistory($org, $head['revision'], $head['hash'], $payload, $signature, $state['recoveryPublicKey']);
        $update = $this->pdo->prepare('UPDATE owner_signing_roots SET device_id = ?, signing_key_id = ?, public_key_base64url = ?,
            key_generation = 1 WHERE organization_id = ?');
        $update->execute([$deviceId, $keyId, $publicKey, $org]);
    }

    private function recoverCurrentDevice(): void
    {
        $candidate = $this->authenticateRecoveryCandidate();
        $result = $this->transaction(function () use ($candidate): array {
            $head = $this->database->lockRevocationHistoryHead($candidate['organizationId']);
            $query = $this->pdo->prepare('SELECT d.device_id, d.token_hash, d.scope, d.revoked_at, d.self_recovery_allowed,
                d.name, d.client_type, u.organization_id, u.status FROM devices d JOIN users u ON u.user_id = d.user_id
                WHERE d.user_id = ? ORDER BY d.device_id FOR UPDATE');
            $query->execute([$candidate['userId']]);
            $devices = $query->fetchAll();
            $target = null;
            $activeFull = 0;
            foreach ($devices as $device) {
                if ($device['scope'] === 'full' && $device['revoked_at'] === null) $activeFull++;
                if ($device['device_id'] === $candidate['deviceId']) $target = $device;
            }
            $authorization = $this->header('Authorization') ?? '';
            $token = str_starts_with($authorization, 'Bearer ') ? substr($authorization, 7) : '';
            $actualHash = Security::tokenHash($token);
            if (!$target || $target['organization_id'] !== $candidate['organizationId'] ||
                $target['status'] !== 'active' || $target['scope'] !== 'full' || $target['revoked_at'] === null ||
                (int)$target['self_recovery_allowed'] !== 1 ||
                !Security::safeHashEquals($actualHash, (string)$target['token_hash'])) {
                throw new ApiException(401, 'UNAUTHORIZED', 'Valid revoked full-device authentication is required');
            }
            $transfer = $this->pdo->prepare("SELECT 1 FROM owner_transfers
                WHERE state = 'completed' AND old_owner_user_id = ? AND organization_id = ?
                  AND completed_at >= ? LIMIT 1 FOR UPDATE");
            $transfer->execute([$candidate['userId'], $candidate['organizationId'], (string)$target['revoked_at']]);
            if ($transfer->fetchColumn()) {
                throw new ApiException(401, 'UNAUTHORIZED', 'Valid revoked full-device authentication is required');
            }
            if ($activeFull > 0) {
                throw new ApiException(409, 'REVISION_CONFLICT', 'An active full device already exists');
            }
            $state = $this->revocationState($candidate['userId']);
            $now = $this->now();
            $body = $this->body();
            $this->onlyKeys($body, ['deviceId', 'deviceToken', 'ownerRecovery']);
            $deviceId = Validator::uuid($body['deviceId'] ?? null, 'deviceId');
            $replacementTokenHash = Security::tokenHash($this->base64UrlBytes($body['deviceToken'] ?? null, 32, 'deviceToken'));
            $existing = $this->pdo->prepare('SELECT 1 FROM devices WHERE device_id = ? OR token_hash = ? FOR UPDATE');
            $existing->execute([$deviceId, $replacementTokenHash]);
            if ($existing->fetchColumn()) {
                throw new ApiException(409, 'REVISION_CONFLICT', 'Replacement device or credential already exists');
            }
            $update = $this->pdo->prepare('UPDATE devices SET self_recovery_allowed = 0 WHERE device_id = ? AND user_id = ?');
            $update->execute([$candidate['deviceId'], $candidate['userId']]);
            $insert = $this->pdo->prepare("INSERT INTO devices (device_id, user_id, token_hash, name, scope, client_type, created_at)
                VALUES (?, ?, ?, ?, 'full', ?, ?)");
            $insert->execute([$deviceId, $candidate['userId'], $replacementTokenHash, $target['name'], $target['client_type'], $now]);
            if (array_key_exists('ownerRecovery', $body)) {
                if ($head === null) throw new ApiException(409, 'REVISION_CONFLICT', 'Revocation checkpoint is required', 0);
                $this->applyOwnerRecovery($candidate, $deviceId, $head, $body['ownerRecovery']);
            }
            $this->advanceRevocationState($candidate['userId'], $state, (int)$state['minimum_epoch'], $now);
            return ['deviceId' => $deviceId, 'state' => 'active',
                'revocationRevision' => (int)$state['revision'] + 1];
        });
        $this->respond($result);
    }

    /** @param array{deviceId:string,userId:string,organizationId:string,role:string,scope:string,status:string} $device */
    private function refreshRevocationActor(array $device): array
    {
        $token = substr($this->header('Authorization') ?? '', 7);
        $actor = $this->pdo->prepare("SELECT u.role FROM devices d JOIN users u ON u.user_id = d.user_id
            WHERE d.device_id = ? AND u.user_id = ? AND u.organization_id = ? AND d.token_hash = ?
                AND u.status = 'active' AND d.scope = 'full' AND d.revoked_at IS NULL FOR UPDATE");
        $actor->execute([$device['deviceId'], $device['userId'], $device['organizationId'], Security::tokenHash($token)]);
        $role = $actor->fetchColumn();
        if (!is_string($role)) throw new ApiException(401, 'UNAUTHORIZED', 'Valid device authentication is required');
        $device['role'] = $role;
        return $device;
    }

    private function replaceBootstrapCredential(): void
    {
        $owner = $this->ownerOnly();
        $body = $this->body();
        $this->onlyKeys($body, ['operationId', 'expiresAt', 'replacementToken', 'signature']);
        $operationId = Validator::uuid($body['operationId'] ?? null, 'operationId');
        $replacement = Security::tokenHash($this->base64UrlBytes($body['replacementToken'] ?? null, 32, 'replacementToken'));
        $signature = $this->base64UrlBytes($body['signature'] ?? null, 64, 'signature');
        $expiresAt = $body['expiresAt'] ?? null;
        $this->transaction(function () use ($owner, $operationId, $replacement, $signature, $expiresAt): void {
            $this->database->lockRevocationHistoryHead($owner['organizationId']);
            $owner = $this->refreshRevocationActor($owner);
            if ($owner['role'] !== 'owner') throw new ApiException(403, 'FORBIDDEN', 'Owner access required');
            $root = $this->activeOwnerSigningRoot();
            $root->execute([$owner['organizationId'], $owner['userId'], $owner['deviceId']]);
            $signer = $root->fetch();
            if (!$signer) throw new ApiException(403, 'FORBIDDEN', 'Confirmed Owner signing key is required');
            $now = (int) floor(microtime(true) * 1000);
            if (!is_int($expiresAt) || $expiresAt <= $now || $expiresAt - $now > 300000) {
                throw new ApiException(400, 'INVALID_REQUEST', 'Credential replacement has an invalid expiry');
            }
            $current = Security::tokenHash(substr($this->header('Authorization') ?? '', 7));
            $proof = json_encode([
                'key-vault/bootstrap-credential-replacement/v1',
                $owner['organizationId'], $owner['userId'], $owner['deviceId'],
                $signer['signing_key_id'], (int)$signer['key_generation'], $operationId,
                Security::base64Url($current), Security::base64Url($replacement), $expiresAt,
            ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
            if (!Security::verifyEd25519($proof, $signature, $signer['public_key_base64url'])) {
                throw new ApiException(403, 'FORBIDDEN', 'The confirmed Owner device must sign the credential replacement');
            }

            $update = $this->pdo->prepare('UPDATE devices SET token_hash = ?, bootstrap_credential_replaced_at = ?
                WHERE device_id = ? AND token_hash = ? AND bootstrap_credential_replaced_at IS NULL');
            try {
                $update->execute([$replacement, $this->now(), $owner['deviceId'], $current]);
            } catch (PDOException $error) {
                if (!$this->isConstraintViolation($error)) throw $error;
                throw new ApiException(409, 'REVISION_CONFLICT', 'Replacement credential is already registered');
            }
            if ($update->rowCount() !== 1) {
                throw new ApiException(409, 'REVISION_CONFLICT', 'Bootstrap credential has already been replaced');
            }
        });
        $this->respond(null, 204);
    }

    private function registeredRevocationSigner(array $device): array
    {
        $registered = $this->pdo->prepare('SELECT k.* FROM device_signing_keys k
            LEFT JOIN signing_key_revocations r ON r.user_id = k.user_id AND r.signing_key_id = k.signing_key_id
            WHERE k.device_id = ? AND r.signing_key_id IS NULL FOR UPDATE');
        $registered->execute([$device['deviceId']]);
        $key = $registered->fetch();
        if (!$key) throw new ApiException(403, 'FORBIDDEN', 'Registered signing key is required');
        $this->assertSigningKeyRow($key, $device);
        return $key;
    }

    private function confirmedRevocationSigner(array $device): array
    {
        $key = $this->registeredRevocationSigner($device);
        $root = $this->activeOwnerSigningRoot();
        $root->execute([$device['organizationId'], $device['userId'], $device['deviceId']]);
        if ($root->fetchColumn() !== $key['public_key_base64url']) {
            throw new ApiException(403, 'FORBIDDEN', 'Confirmed Owner signing key is required');
        }
        return $key;
    }

    private function staffRevocationGrant(string $organizationId, string $deviceId): ?array
    {
        $lookup = $this->pdo->prepare("SELECT payload_json FROM revocation_history
            WHERE organization_id = ? AND JSON_VALUE(payload_json, '$[9]') = 'staff-grant'
                AND JSON_VALUE(payload_json, '$[13][0]') = ? ORDER BY revision DESC LIMIT 1");
        $lookup->execute([$organizationId, $deviceId]);
        $payload = $lookup->fetchColumn();
        return $payload === false ? null : json_decode($payload, true, 512, JSON_THROW_ON_ERROR);
    }

    private function getRevocationHistory(): void
    {
        $device = $this->authenticate();
        $rawAfter = $_GET['after'] ?? '0';
        if (!is_string($rawAfter) || preg_match('/^(0|[1-9][0-9]*)$/D', $rawAfter) !== 1 ||
            (int)$rawAfter > 9007199254740991) {
            throw new ApiException(400, 'INVALID_REQUEST', 'after is invalid');
        }
        $result = $this->transaction(function () use ($device, $rawAfter): array {
            $head = $this->database->lockRevocationHistoryHead($device['organizationId']);
            $device = $this->refreshRevocationActor($device);
            $rows = $this->pdo->prepare('SELECT payload_json AS payload, signature FROM revocation_history
                WHERE organization_id = ? AND revision > ? ORDER BY revision LIMIT 100');
            $rows->execute([$device['organizationId'], (int)$rawAfter]);
            return ['head' => $head, 'records' => $rows->fetchAll()];
        });
        header('Cache-Control: no-store');
        $this->respond($result);
    }

    private function revocationCheckpoint(bool $write): void
    {
        $owner = $this->ownerOnly();
        $body = $write ? $this->body() : [];
        $this->onlyKeys($body, ['signature']);
        $result = $this->transaction(function () use ($owner, $body, $write): array {
            $head = $this->database->lockRevocationHistoryHead($owner['organizationId']);
            $owner = $this->refreshRevocationActor($owner);
            if ($owner['role'] !== 'owner') throw new ApiException(403, 'FORBIDDEN', 'Owner access required');
            if ($head !== null) {
                if ($write) throw new ApiException(409, 'REVISION_CONFLICT', 'Revocation history already exists', $head['revision']);
                return ['payload' => null, 'head' => $head];
            }
            $key = $this->confirmedRevocationSigner($owner);
            $devices = $this->pdo->prepare('SELECT d.device_id FROM devices d JOIN users u ON u.user_id = d.user_id
                WHERE u.organization_id = ? AND d.revoked_at IS NOT NULL ORDER BY d.device_id FOR UPDATE');
            $devices->execute([$owner['organizationId']]);
            $keys = $this->pdo->prepare("SELECT signing_key_id FROM signing_key_revocations WHERE organization_id = ?
                UNION
                SELECT JSON_UNQUOTE(JSON_EXTRACT(rotation_approval_json, '$.from.keyId')) AS signing_key_id
                FROM owner_transfers WHERE organization_id = ? AND state = 'completed'
                    AND JSON_TYPE(JSON_EXTRACT(rotation_approval_json, '$.from.keyId')) = 'STRING'
                ORDER BY signing_key_id");
            $keys->execute([$owner['organizationId'], $owner['organizationId']]);
            $zero = str_repeat('0', 64);
            $payload = json_encode([
                'key-vault/revocation-history/v1', $owner['organizationId'], 0, $zero, 1,
                $owner['userId'], $owner['deviceId'], $key['signing_key_id'], 'owner', 'checkpoint',
                $owner['userId'], $devices->fetchAll(PDO::FETCH_COLUMN),
                $keys->fetchAll(PDO::FETCH_COLUMN),
            ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
            if ($write) {
                $signature = $this->base64UrlBytes($body['signature'] ?? null, 64, 'signature');
                $head = $this->database->appendRevocationHistory($owner['organizationId'], 0, $zero,
                    $payload, $signature, $key['public_key_base64url']);
            }
            return ['payload' => $payload, 'head' => $head];
        });
        $this->respond($result, $write ? 201 : 200);
    }

    private function registerOwnerRecoveryKey(): void
    {
        $owner = $this->ownerOnly();
        $body = $this->body();
        $this->onlyKeys($body, ['publicKey', 'history']);
        $publicKey = array_key_exists('publicKey', $body) && $body['publicKey'] === null
            ? null : $this->base64UrlBytes($body['publicKey'] ?? null, 32, 'publicKey');
        $this->transaction(function () use ($owner, $body, $publicKey): void {
            $head = $this->database->lockRevocationHistoryHead($owner['organizationId']);
            $owner = $this->refreshRevocationActor($owner);
            if ($owner['role'] !== 'owner') throw new ApiException(403, 'FORBIDDEN', 'Owner access required');
            if ($head === null) throw new ApiException(409, 'REVISION_CONFLICT', 'Revocation checkpoint is required', 0);
            $root = $this->activeOwnerSigningRoot();
            $root->execute([$owner['organizationId'], $owner['userId'], $owner['deviceId']]);
            if ($root->fetchColumn() === false) {
                throw new ApiException(403, 'FORBIDDEN', 'The trusted Owner device must register the recovery key');
            }
            $this->appendRevocationOperation($head, $owner, $owner['userId'], 'owner-recovery-key', [], [],
                [$publicKey], $body);
        });
        $this->respond(['registered' => true], 201);
    }

    private function listOwnerRevocationTargets(string $userId): void
    {
        $owner = $this->ownerOnly();
        $deviceIds = $this->transaction(function () use ($owner, $userId): array {
            $owner = $this->refreshRevocationActor($owner);
            if ($owner['role'] !== 'owner') throw new ApiException(403, 'FORBIDDEN', 'Owner access required');
            $devices = $this->pdo->prepare("SELECT d.device_id FROM devices d JOIN users u ON u.user_id = d.user_id
                WHERE u.organization_id = ? AND d.user_id = ? AND
                    ((d.revoked_at IS NULL AND (d.scope = 'full' OR d.user_id = ?)) OR d.self_recovery_allowed = 1)
                ORDER BY d.device_id");
            $devices->execute([$owner['organizationId'], $userId, $owner['userId']]);
            return $devices->fetchAll(PDO::FETCH_COLUMN);
        });
        header('Cache-Control: no-store');
        $this->respond(['deviceIds' => $deviceIds]);
    }

    private function readStaffRevocationKeys(array $owner, ?string $selected): array
    {
        $rows = $this->pdo->prepare("SELECT d.device_id, d.user_id, u.role
            FROM devices d JOIN users u ON u.user_id = d.user_id JOIN device_signing_keys k ON k.device_id = d.device_id
            WHERE u.organization_id = ? AND u.status = 'active' AND u.role IN ('member', 'manager')
                AND d.scope = 'full' AND d.revoked_at IS NULL AND (? IS NULL OR d.device_id = ?) ORDER BY d.device_id");
        $rows->execute([$owner['organizationId'], $selected, $selected]);
        $staff = [];
        foreach ($rows->fetchAll() as $row) {
            $target = ['organizationId' => $owner['organizationId'], 'deviceId' => $row['device_id'],
                'userId' => $row['user_id'], 'role' => $row['role'], 'scope' => 'full', 'status' => 'active'];
            try {
                $key = $this->registeredRevocationSigner($target);
            } catch (ApiException $error) {
                if ($error->status !== 403) throw $error;
                continue;
            }
            $staff[] = ['deviceId' => $target['deviceId'], 'userId' => $target['userId'], 'role' => $target['role'],
                'signingKeyId' => $key['signing_key_id'], 'publicKey' => $key['public_key_base64url']];
        }
        return $staff;
    }

    private function ownerStaffRevocationKeys(bool $write): void
    {
        $owner = $this->ownerOnly();
        $body = $write ? $this->body() : [];
        $this->onlyKeys($body, ['deviceId', 'history']);
        $selected = $write ? Validator::uuid($body['deviceId'] ?? null, 'deviceId') : null;
        $result = $this->transaction(function () use ($owner, $body, $selected): array {
            $head = $this->database->lockRevocationHistoryHead($owner['organizationId']);
            $owner = $this->refreshRevocationActor($owner);
            if ($owner['role'] !== 'owner') throw new ApiException(403, 'FORBIDDEN', 'Owner access required');
            $staff = $this->readStaffRevocationKeys($owner, $selected);
            if ($selected === null) return ['staff' => $staff];
            if ($head === null) throw new ApiException(409, 'REVISION_CONFLICT', 'Revocation checkpoint is required', 0);
            $root = $this->activeOwnerSigningRoot();
            $root->execute([$owner['organizationId'], $owner['userId'], $owner['deviceId']]);
            if ($root->fetchColumn() === false) {
                throw new ApiException(403, 'FORBIDDEN', 'The trusted Owner device must approve the staff key');
            }
            if (!$staff) throw new ApiException(409, 'REVISION_CONFLICT', 'Staff signing key is unavailable');
            $target = $staff[0];
            $this->appendRevocationOperation($head, $owner, $target['userId'], 'staff-grant', [], [],
                [$target['deviceId'], $target['signingKeyId'], $target['role'], $target['publicKey']], $body);
            return ['registered' => true];
        });
        header('Cache-Control: no-store');
        $this->respond($result, $write ? 201 : 200);
    }

    /** @param array{revision:int,hash:string} $head */
    private function appendRevocationOperation(array $head, array $device, string $targetUserId, string $action,
        array $revokedDeviceIds, array $revokedSigningKeyIds, ?array $details = null, ?array $requestBody = null): void
    {
        $body = $requestBody ?? $this->body(true);
        if ($requestBody === null) $this->onlyKeys($body, ['history']);
        if (!isset($body['history'])) {
            throw new ApiException(409, 'REVISION_CONFLICT', 'Signed revocation history is required', $head['revision']);
        }
        $history = Validator::object($body['history']);
        $this->onlyKeys($history, ['previousRevision', 'previousHash', 'signature']);
        if (($history['previousRevision'] ?? null) !== $head['revision'] ||
            ($history['previousHash'] ?? null) !== $head['hash']) {
            throw new ApiException(409, 'REVISION_CONFLICT', 'Revocation history changed', $head['revision']);
        }
        if ($device['role'] === 'owner') {
            $key = $this->confirmedRevocationSigner($device);
        } else {
            $key = $this->registeredRevocationSigner($device);
            $grant = $this->staffRevocationGrant($device['organizationId'], $device['deviceId']);
            $expected = [$device['deviceId'], $key['signing_key_id'], $device['role'], $key['public_key_base64url']];
            if (($grant[10] ?? null) !== $device['userId'] || ($grant[13] ?? null) !== $expected ||
                $targetUserId !== $device['userId']) {
                throw new ApiException(403, 'FORBIDDEN', 'Owner-confirmed staff signing key is required');
            }
            foreach ($revokedDeviceIds as $targetDeviceId) {
                $targetGrant = $this->staffRevocationGrant($device['organizationId'], $targetDeviceId);
                if (($targetGrant[10] ?? null) !== $targetUserId) {
                    throw new ApiException(403, 'FORBIDDEN', 'Owner-confirmed target device is required');
                }
            }
            if ($action === 'signing-key-revoke') {
                $targetGrant = $this->staffRevocationGrant($device['organizationId'], $details[0]);
                if (($targetGrant[10] ?? null) !== $targetUserId ||
                    ($targetGrant[13][1] ?? null) !== $revokedSigningKeyIds[0]) {
                    throw new ApiException(403, 'FORBIDDEN', 'Owner-confirmed target signing key is required');
                }
            }
        }
        $record = [
            'key-vault/revocation-history/v1', $device['organizationId'], $head['revision'], $head['hash'],
            $head['revision'] + 1, $device['userId'], $device['deviceId'], $key['signing_key_id'], $device['role'],
            $action, $targetUserId, $revokedDeviceIds, $revokedSigningKeyIds,
        ];
        if ($details !== null) $record[] = $details;
        $payload = json_encode($record, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $signature = $history['signature'] ?? null;
        if (!is_string($signature)) throw new ApiException(400, 'INVALID_REQUEST', 'signature is invalid');
        $this->database->appendRevocationHistory($device['organizationId'], $head['revision'], $head['hash'],
            $payload, $signature, $key['public_key_base64url']);
    }

    private function revokeDevice(string $targetId): void
    {
        $device = $this->authenticate();
        $query = $this->queryParameters();
        if ($query === []) {
            $this->transaction(function () use ($targetId, $device): void {
                $head = $this->database->lockRevocationHistoryHead($device['organizationId']);
                $device = $this->refreshRevocationActor($device);
                $target = $this->revocationTarget($targetId, $device);
                $state = $this->revocationState((string)$target['user_id']);
                $selfRecoveryAllowed = $device['scope'] === 'full' && $device['deviceId'] === $targetId ? 1 : 0;
                if ($target['revoked_at'] !== null &&
                    ($selfRecoveryAllowed === 1 || (int)$target['self_recovery_allowed'] === 0)) return;
                if ($head !== null) {
                    $this->appendRevocationOperation($head, $device, (string)$target['user_id'], 'device-revoke', [$targetId], []);
                }
                $now = $this->now();
                $update = $this->pdo->prepare('UPDATE devices SET revoked_at = COALESCE(revoked_at, ?), self_recovery_allowed = ?
                    WHERE device_id = ?');
                $update->execute([$now, $selfRecoveryAllowed, $targetId]);
                if ($update->rowCount() !== 1) throw new ApiException(409, 'REVISION_CONFLICT', 'Device revocation changed');
                $this->advanceRevocationState((string)$target['user_id'], $state, (int)$state['minimum_epoch'], $now);
            });
            $this->respond(null, 204);
        }

        $this->onlyKeys($query, ['signing_key_id', 'minimum_epoch']);
        $signingKeyId = $query['signing_key_id'] ?? null;
        if (!is_string($signingKeyId) || preg_match('/^[a-z0-9-]{1,64}$/D', $signingKeyId) !== 1) {
            throw new ApiException(400, 'INVALID_REQUEST', 'signing_key_id is invalid');
        }
        $minimumEpoch = $this->unsignedSafeInteger($query['minimum_epoch'] ?? null, 'minimum_epoch');
        $expectedRevision = $this->requiredIfMatchRevision();
        $this->transaction(function () use ($targetId, $device, $signingKeyId, $minimumEpoch, $expectedRevision): void {
            $head = $this->database->lockRevocationHistoryHead($device['organizationId']);
            $device = $this->refreshRevocationActor($device);
            $target = $this->revocationTarget($targetId, $device);
            $userId = (string)$target['user_id'];
            $state = $this->revocationState($userId);
            $registered = $this->pdo->prepare('SELECT * FROM device_signing_keys
                WHERE user_id = ? AND signing_key_id = ? FOR UPDATE');
            $registered->execute([$userId, $signingKeyId]);
            $key = $registered->fetch();
            $find = $this->pdo->prepare('SELECT * FROM signing_key_revocations
                WHERE user_id = ? AND signing_key_id = ? FOR UPDATE');
            $find->execute([$userId, $signingKeyId]);
            $existing = $find->fetch();
            if ($existing) {
                $this->assertRevocationRow($existing, (string)$target['organization_id'], $userId);
                if ($existing['device_id'] !== $targetId) {
                    throw new ApiException(409, 'INVALID_REQUEST', 'Signing key is bound to another device');
                }
            }
            if ($existing && (int)$state['minimum_epoch'] >= $minimumEpoch) return;
            if (!$existing) {
                if (!$key || $key['device_id'] !== $targetId) {
                    throw new ApiException(409, 'INVALID_REQUEST', 'Signing key is not registered for this device');
                }
                $this->assertSigningKeyRow($key, ['organizationId' => (string)$target['organization_id'],
                    'userId' => $userId, 'deviceId' => $targetId]);
            }
            if ((int)$state['revision'] !== $expectedRevision || $minimumEpoch < (int)$state['minimum_epoch']) {
                throw new ApiException(409, 'REVISION_CONFLICT', 'Revocation snapshot has a newer revision', (int)$state['revision']);
            }
            $nextRevision = $expectedRevision + 1;
            $now = $this->now();
            if ($head !== null) {
                $this->appendRevocationOperation($head, $device, $userId, 'signing-key-revoke', [], [$signingKeyId],
                    [$targetId, $minimumEpoch]);
            }
            $rowHash = $this->revocationRowHash((string)$target['organization_id'], $userId, $targetId,
                $signingKeyId, $nextRevision, $minimumEpoch, $now, $device['deviceId']);
            if ($existing) {
                $write = $this->pdo->prepare('UPDATE signing_key_revocations SET revocation_revision = ?,
                    minimum_epoch = ?, revoked_at = ?, actor_device_id = ?, row_sha256 = ?
                    WHERE user_id = ? AND signing_key_id = ? AND row_sha256 = ?');
                $write->execute([$nextRevision, $minimumEpoch, $now, $device['deviceId'], $rowHash,
                    $userId, $signingKeyId, $existing['row_sha256']]);
            } else {
                $write = $this->pdo->prepare('INSERT INTO signing_key_revocations
                    (organization_id, user_id, device_id, signing_key_id, revocation_revision, minimum_epoch,
                    revoked_at, actor_device_id, row_sha256) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)');
                $write->execute([$target['organization_id'], $userId, $targetId, $signingKeyId,
                    $nextRevision, $minimumEpoch, $now, $device['deviceId'], $rowHash]);
            }
            if ($write->rowCount() !== 1) throw new ApiException(409, 'REVISION_CONFLICT', 'Signing key revocation changed');
            $this->advanceRevocationState($userId, $state, $minimumEpoch, $now);
        });
        $this->respond(null, 204);
    }

    private function listOwnDevices(): void
    {
        $device = $this->authenticate();
        if ($device['scope'] !== 'full') throw new ApiException(403, 'FORBIDDEN', 'Full device scope is required');
        $result = $this->transaction(function () use ($device): array {
            $query = $this->pdo->prepare("SELECT d.device_id,d.name,d.client_type,d.scope,d.created_at,d.revoked_at,
                EXISTS (SELECT 1 FROM device_pairings p WHERE p.new_device_id = d.device_id AND p.user_id = d.user_id
                    AND p.state = 'completed' AND p.recovery_approval_json IS NOT NULL) AS recovered
                FROM devices d WHERE d.user_id = ? ORDER BY d.created_at,d.device_id FOR UPDATE");
            $query->execute([$device['userId']]);
            $devices = [];
            $revokedDeviceIds = [];
            while ($row = $query->fetch()) {
                if ($row['revoked_at'] !== null) $revokedDeviceIds[] = (string)$row['device_id'];
                if ($row['scope'] !== 'full') continue;
                $devices[] = ['id' => $row['device_id'], 'name' => $row['name'],
                    'clientType' => $row['client_type'], 'createdAt' => $row['created_at'], 'revokedAt' => $row['revoked_at'],
                    'current' => $row['device_id'] === $device['deviceId'],
                    ...((bool)$row['recovered'] ? ['recovered' => true] : [])];
            }
            sort($revokedDeviceIds, SORT_STRING);
            $state = $this->revocationState($device['userId']);
            $revokedKeys = $this->pdo->prepare('SELECT * FROM signing_key_revocations
                WHERE user_id = ? ORDER BY signing_key_id FOR UPDATE');
            $revokedKeys->execute([$device['userId']]);
            $revokedKeyIds = [];
            foreach ($revokedKeys->fetchAll() as $row) {
                $this->assertRevocationRow($row, $device['organizationId'], $device['userId']);
                $revokedKeyIds[] = (string)$row['signing_key_id'];
            }
            return ['devices' => $devices, 'revocation_snapshot' => [
                'revision' => (int)$state['revision'],
                'generated_at' => $this->now(),
                'revoked_device_ids' => $revokedDeviceIds,
                'revoked_signing_key_ids' => $revokedKeyIds,
                'minimum_epoch' => (int)$state['minimum_epoch'],
            ]];
        });
        $this->respond($result);
    }

    public static function assertReadinessSchema(PDO $pdo): void
    {
        $requiredColumns = self::READINESS_REQUIRED_COLUMNS;
        foreach (Database::USE_ONLY_TABLES as $tableName) {
            $columns = self::READINESS_USE_ONLY_COLUMNS[$tableName] ?? null;
            if ($columns === null) throw new ApiException(503, 'INCOMPATIBLE_CLIENT', 'Server schema is not ready');
            $requiredColumns[$tableName] = $columns;
        }
        try {
            foreach ($requiredColumns as $tableName => $columns) {
                $pdo->query('SELECT ' . implode(', ', $columns) . " FROM {$tableName} WHERE 1 = 0");
            }
        } catch (PDOException) {
            throw new ApiException(503, 'INCOMPATIBLE_CLIENT', 'Server schema is not ready');
        }
    }

    private function readiness(): void
    {
        $missing = Security::missingExtension();
        if ($missing !== null) throw new ApiException(503, 'INCOMPATIBLE_CLIENT', $missing);
        self::assertReadinessSchema($this->pdo);
        $this->respond(['status'=>'ready','schemaVersion'=>3,'capabilities'=>[
            'encrypted-space-sync','staff-zero-knowledge-provisioning','device-revocation','staff-suspension',
            'staff-reactivation','signer-revocation-snapshot-v1','signer-registration-state-v1',
        ]]);
    }

    private function listSpaces(): void
    {
        $device = $this->authenticate();
        $statement = $this->pdo->prepare("SELECT DISTINCT s.* FROM spaces s
            LEFT JOIN space_members sm ON sm.space_id = s.space_id AND sm.user_id = ?
            WHERE s.organization_id = ? AND
              (? = 'owner' OR (s.kind = 'personal' AND s.owner_user_id = ?) OR
               (s.kind = 'shared' AND sm.user_id IS NOT NULL))
            ORDER BY s.kind, s.space_id");
        $statement->execute([$device['userId'], $device['organizationId'], $device['role'], $device['userId']]);
        $spaces = [];
        while ($row = $statement->fetch()) $spaces[] = $this->serializeSpace($row, false);
        $this->respond(['spaces' => $spaces]);
    }

    private function createSpace(): void
    {
        $device = $this->authenticate();
        $body = $this->body();
        $spaceId = array_key_exists('id', $body) ? Validator::uuid($body['id'], 'id') : Security::uuidV4();
        $kind = $body['kind'] ?? null;
        if ($kind !== 'shared' && $kind !== 'personal') throw new ApiException(400, 'INVALID_REQUEST', 'kind is invalid');
        $ownerUserId = null;
        if ($kind === 'personal') {
            $ownerUserId = array_key_exists('ownerUserId', $body)
                ? Validator::uuid($body['ownerUserId'], 'ownerUserId') : $device['userId'];
            if ($ownerUserId !== $device['userId'] && $device['role'] !== 'owner') {
                throw new ApiException(404, 'NOT_FOUND', 'User not found');
            }
        } elseif ($device['role'] === 'member') {
            throw new ApiException(404, 'NOT_FOUND', 'Resource not found');
        }
        $encrypted = Validator::envelope($body['envelope'] ?? null, $spaceId, $this->config->maxEnvelopeBytes, 1);
        $requestedMembers = [];
        if (array_key_exists('memberUserIds', $body)) {
            if (!is_array($body['memberUserIds'])) throw new ApiException(400, 'INVALID_REQUEST', 'memberUserIds is invalid');
            foreach ($body['memberUserIds'] as $id) $requestedMembers[] = Validator::uuid($id, 'memberUserIds');
        }
        $now = $this->now();
        try {
            $this->transaction(function () use ($device, $spaceId, $kind, $ownerUserId, $encrypted, $requestedMembers, $now): void {
                if ($ownerUserId !== null) $this->assertActiveOrganizationUser($ownerUserId, $device['organizationId'], 'User not found');
                $insert = $this->pdo->prepare('INSERT INTO spaces
                    (space_id, organization_id, kind, owner_user_id, revision, envelope_json,
                     payload_hash, envelope_hash, created_at, updated_at, updated_by_device_id)
                    VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)');
                $insert->execute([$spaceId, $device['organizationId'], $kind, $ownerUserId, $encrypted['json'],
                    $encrypted['payloadHash'], $encrypted['envelopeHash'], $now, $now, $device['deviceId']]);
                $revision = $this->pdo->prepare('INSERT INTO space_revisions
                    (space_id, revision, envelope_json, payload_hash, envelope_hash, created_at, device_id)
                    VALUES (?, 1, ?, ?, ?, ?, ?)');
                $revision->execute([$spaceId, $encrypted['json'], $encrypted['payloadHash'],
                    $encrypted['envelopeHash'], $now, $device['deviceId']]);
                if ($kind === 'shared') {
                    $members = array_values(array_unique(array_merge([$device['userId']], $requestedMembers)));
                    $memberInsert = $this->pdo->prepare("INSERT INTO space_members (space_id, user_id, permission) VALUES (?, ?, 'write')");
                    foreach ($members as $userId) {
                        $this->assertActiveOrganizationUser($userId, $device['organizationId'], 'Member not found');
                        $memberInsert->execute([$spaceId, $userId]);
                    }
                }
            });
        } catch (PDOException $error) {
            if ($this->isConstraintViolation($error)) throw new ApiException(400, 'INVALID_REQUEST', 'Space already exists or is invalid');
            throw $error;
        }
        $row = $this->rawSpace($spaceId);
        header('ETag: "1"');
        $this->respond($this->serializeSpace($row, true), 201);
    }

    private function headSpace(string $spaceId): void
    {
        $device = $this->authenticate();
        $row = $this->accessibleSpace($spaceId, $device, false);
        header('ETag: "' . $row['revision'] . '"');
        header('X-Key-Vault-Revision: ' . $row['revision']);
        header('X-Vault-Revision: ' . $row['revision']);
        header('X-Key-Vault-Envelope-Hash: ' . Security::sha256Base64Url((string)$row['envelope_json']));
        header('X-Key-Vault-Updated-At: ' . $row['updated_at']);
        $this->respond(null);
    }

    private function getSpace(string $spaceId): void
    {
        $device = $this->authenticate();
        $row = $this->accessibleSpace($spaceId, $device, false);
        header('ETag: "' . $row['revision'] . '"');
        header('X-Key-Vault-Envelope-Hash: ' . Security::sha256Base64Url((string)$row['envelope_json']));
        $this->respond($this->serializeSpace($row, true));
    }

    private function updateSpace(string $spaceId): void
    {
        $device = $this->authenticate();
        $this->accessibleSpace($spaceId, $device, true);
        $match = $this->header('If-Match') ?? '';
        if (preg_match('/^(?:W\/)?"?(\d+)"?$/D', $match, $matches) !== 1) {
            throw new ApiException(400, 'INVALID_REQUEST', 'If-Match revision is required');
        }
        $expected = (int)$matches[1];
        $body = $this->body();
        $encrypted = Validator::envelope($body['envelope'] ?? null, $spaceId, $this->config->maxEnvelopeBytes, $expected < PHP_INT_MAX ? $expected + 1 : null);
        $now = $this->now();
        $nextRevision = $this->transaction(function () use ($spaceId, $device, $expected, $encrypted, $now): int {
            $current = $this->accessibleSpace($spaceId, $device, true, true);
            $this->assertSharedKeyRotationNotPending($spaceId);
            $revision = (int)$current['revision'];
            if ($revision !== $expected) {
                throw new ApiException(409, 'REVISION_CONFLICT', 'Space has a newer revision', $revision);
            }
            Validator::assertEnvelopeKeyUpdateAllowed($encrypted['json'], (string)$current['envelope_json']);
            return $this->writeSpaceRevision($device['deviceId'], $spaceId, $expected, $encrypted, $now);
        });
        $updated = $this->rawSpace($spaceId);
        header('ETag: "' . $nextRevision . '"');
        $this->respond($this->serializeSpace($updated, true));
    }

    private function addRecipientProof(string $spaceId): void
    {
        $device = $this->authenticate();
        $body = $this->body();
        $this->onlyKeys($body, ['expectedRevision', 'recipientProof', 'syncRevision']);
        $expected = $this->unsignedSafeIntegerValue($body['expectedRevision'] ?? null, 'expectedRevision');
        if ($expected < 1 || Security::decodedBase64UrlLength($body['recipientProof'] ?? null) !== 32) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Expected revision and recipient proof are required');
        }
        $revision = $this->transaction(function () use ($device, $spaceId, $body, $expected): int {
            $row = $this->accessibleSpace($spaceId, $device, false, true);
            if ($row['kind'] !== 'shared') throw new ApiException(404, 'NOT_FOUND', 'Space not found');
            $this->assertSharedKeyRotationNotPending($spaceId);
            if ((int)$row['revision'] !== $expected) {
                throw new ApiException(409, 'REVISION_CONFLICT', 'Space has a newer revision', (int)$row['revision']);
            }
            $envelope = $this->decodeStoredJson((string)$row['envelope_json']);
            $indexes = [];
            foreach ($envelope['wrappedKeys'] as $index => $wrapped) {
                $wrap = Validator::object($wrapped);
                if (($wrap['recipientType'] ?? null) === 'user' && ($wrap['recipientId'] ?? null) === $device['userId']) {
                    $indexes[] = $index;
                }
            }
            if (count($indexes) !== 1 || array_key_exists('recipientProof', Validator::object($envelope['wrappedKeys'][$indexes[0]]))) {
                throw new ApiException(409, 'REVISION_CONFLICT', 'The recipient wrap is missing or already has a proof');
            }
            $index = $indexes[0];
            $envelope['wrappedKeys'][$index] = [...Validator::object($envelope['wrappedKeys'][$index]), 'recipientProof' => $body['recipientProof']];
            if (array_key_exists('syncRevision', $body)) $envelope['syncRevision'] = $body['syncRevision'];
            $encrypted = Validator::envelope($envelope, $spaceId, $this->config->maxEnvelopeBytes, $expected + 1);
            return $this->writeSpaceRevision($device['deviceId'], $spaceId, $expected, $encrypted, $this->now());
        });
        $this->respond(['revision' => $revision]);
    }

    private function assertSharedKeyRotationNotPending(string $spaceId): void
    {
        $pending = $this->pdo->prepare('SELECT 1 FROM pending_shared_key_rotations WHERE space_id = ? FOR UPDATE');
        $pending->execute([$spaceId]);
        if ($pending->fetchColumn() !== false) {
            throw new ApiException(409, 'SHARED_KEY_ROTATION_PENDING', 'The shared Vault key is being rotated');
        }
    }

    private function writeSpaceRevision(string $deviceId, string $spaceId, int $expected, array $encrypted, string $now): int
    {
        $next = $expected + 1;
        $update = $this->pdo->prepare('UPDATE spaces SET revision = ?, envelope_json = ?, payload_hash = ?,
            envelope_hash = ?, updated_at = ?, updated_by_device_id = ? WHERE space_id = ? AND revision = ?');
        $update->execute([$next, $encrypted['json'], $encrypted['payloadHash'], $encrypted['envelopeHash'],
            $now, $deviceId, $spaceId, $expected]);
        if ($update->rowCount() !== 1) {
            $latest = $this->rawSpace($spaceId);
            throw new ApiException(409, 'REVISION_CONFLICT', 'Space has a newer revision', (int)$latest['revision']);
        }
        $insert = $this->pdo->prepare('INSERT INTO space_revisions
            (space_id, revision, envelope_json, payload_hash, envelope_hash, created_at, device_id)
            VALUES (?, ?, ?, ?, ?, ?, ?)');
        $insert->execute([$spaceId, $next, $encrypted['json'], $encrypted['payloadHash'],
            $encrypted['envelopeHash'], $now, $deviceId]);
        $oldestRetained = max(1, $next - $this->config->revisionRetention + 1);
        $delete = $this->pdo->prepare('DELETE FROM space_revisions WHERE space_id = ? AND revision < ?');
        $delete->execute([$spaceId, $oldestRetained]);
        return $next;
    }

    private function getRotationRecipients(): void
    {
        $owner = $this->ownerOnly();
        $query = $this->queryParameters();
        $this->onlyKeys($query, ['shared', 'personal']);
        $spaces = [
            'shared' => Validator::uuid($query['shared'] ?? null, 'shared'),
            'personal' => Validator::uuid($query['personal'] ?? null, 'personal'),
        ];
        $result = $this->transaction(function () use ($owner, $spaces): array {
            $result = [];
            foreach ($spaces as $kind => $spaceId) {
                $space = $this->accessibleSpace($spaceId, $owner, false);
                if ($space['kind'] !== $kind || ($kind === 'personal' && $space['owner_user_id'] !== $owner['userId'])) {
                    throw new ApiException(404, 'NOT_FOUND', 'Space not found');
                }
                $result[$kind] = [
                    'spaceId' => $spaceId,
                    'revision' => (int)$space['revision'],
                    'devices' => $this->rotationRecipientDevices($owner, $spaceId, $kind),
                ];
            }
            return $result;
        });
        $this->respond($result);
    }

    /** Server-only stage. Route the operation only after the organization-wide rotation is implemented. */
    public function commitOwnerSpaceRotation(array $owner, array $spaces): array
    {
        return $this->commitKeyRotation($owner, $spaces, null);
    }

    /** Server-only organization rotation, including all encrypted organizational state. */
    public function commitOrganizationKeyRotation(array $owner, array $request): array
    {
        return $this->runOrganizationKeyRotation($owner, $request, null);
    }

    public function commitSignedOrganizationKeyRotation(array $owner, array $request): array
    {
        $this->onlyKeys($request, ['spaces', 'management', 'trust', 'operationId', 'signature']);
        $operationId = Validator::uuid($request['operationId'] ?? null, 'operationId');
        $signature = $this->base64UrlBytes($request['signature'] ?? null, 64, 'signature');
        unset($request['operationId'], $request['signature']);
        return $this->runOrganizationKeyRotation($owner, $request, [
            'operationId' => $operationId, 'signature' => $signature,
            'requestHash' => VaultRotationProof::digest([$request, $signature]),
        ]);
    }

    private function pendingStaffRotationSpaces(string $organizationId, ?string $operationId = null, bool $forUpdate = false): array
    {
        $sql = 'SELECT p.space_id, p.operation_id, p.revision FROM pending_shared_key_rotations p
            JOIN spaces s USING (space_id)
            WHERE s.organization_id = ? AND (? IS NULL OR p.operation_id = ?) ORDER BY p.space_id';
        $statement = $this->pdo->prepare($sql . ($forUpdate ? ' FOR UPDATE' : ''));
        $statement->execute([$organizationId, $operationId, $operationId]);
        return $statement->fetchAll();
    }

    private function getPendingStaffRotations(): void
    {
        $owner = $this->ownerOnly();
        $result = $this->transaction(function () use ($owner): array {
            $operations = [];
            foreach ($this->pendingStaffRotationSpaces($owner['organizationId'], null, true) as $pending) {
                $space = $this->accessibleSpace($pending['space_id'], $owner, false, true);
                $operationId = $pending['operation_id'];
                $operations[$operationId] ??= ['operationId' => $operationId, 'spaces' => []];
                $operations[$operationId]['spaces'][] = [
                    'spaceId' => $pending['space_id'], 'revision' => (int)$pending['revision'],
                    'kind' => 'shared', 'ownerUserId' => null, 'envelope' => $this->serializeSpace($space, true)['envelope'],
                    'devices' => $this->rotationRecipientDevices($owner, $pending['space_id'], 'shared'),
                    'excludedDeviceIds' => [],
                ];
            }
            return ['operations' => array_values($operations)];
        });
        $this->respond($result);
    }

    private function commitSignedStaffKeyRotation(array $owner, array $request): array
    {
        $this->onlyKeys($request, ['spaces', 'operationId', 'signature']);
        $operationId = Validator::uuid($request['operationId'] ?? null, 'operationId');
        $signature = $this->base64UrlBytes($request['signature'] ?? null, 64, 'signature');
        $spaces = $this->parseRotationSpaces($request['spaces'] ?? null);
        return $this->commitKeyRotation($owner, $spaces, null, [
            'operationId' => $operationId, 'signature' => $signature,
            'requestHash' => VaultRotationProof::digest(['staff-key-rotation', $request['spaces'], $signature]),
        ], null, true);
    }

    private function getRotationDelivery(string $spaceId, bool $staffRotation = false): void
    {
        $device = $this->authenticate();
        $this->pdo->exec('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
        $result = $this->transaction(function () use ($device, $spaceId, $staffRotation): array {
            $active = $this->pdo->prepare("SELECT u.role, o.owner_user_id FROM organizations o
                JOIN users u ON u.organization_id = o.organization_id JOIN devices d ON d.user_id = u.user_id
                WHERE o.organization_id = ? AND u.user_id = ? AND d.device_id = ?
                    AND u.status = 'active' AND d.scope = 'full' AND d.revoked_at IS NULL FOR UPDATE");
            $active->execute([$device['organizationId'], $device['userId'], $device['deviceId']]);
            $access = $active->fetch();
            if (!$access) throw new ApiException(403, 'FORBIDDEN', 'Active full device required');
            $device['role'] = $access['role'];
            $space = $this->accessibleSpace($spaceId, $device, false, true);
            $snapshotsTable = $staffRotation ? 'staff_key_rotation_snapshots' : 'vault_rotation_snapshots';
            $deliveriesTable = $staffRotation ? 'staff_key_rotation_deliveries' : 'vault_rotation_deliveries';
            $snapshot = $this->pdo->prepare("SELECT s.revision, s.envelope_json, d.encrypted_json, d.recipient_generation,
                    r.record_json, r.signature, r.device_id AS signer_device_id
                FROM $snapshotsTable s
                JOIN vault_rotation_operations r USING (organization_id, operation_id)
                JOIN $deliveriesTable d ON d.space_id = s.space_id AND d.revision = s.revision
                WHERE s.organization_id = ? AND s.space_id = ? AND d.device_id = ?
                    AND (? = 0 OR NOT EXISTS (SELECT 1 FROM vault_rotation_snapshots newer
                        WHERE newer.space_id = s.space_id AND newer.revision > s.revision)) FOR UPDATE");
            $snapshot->execute([$device['organizationId'], $spaceId, $device['deviceId'], $staffRotation ? 1 : 0]);
            $row = $snapshot->fetch();
            if (!$row) throw new ApiException(404, 'NOT_FOUND', 'No rotation delivery for this device');
            $scope = array_replace($device, ['userId' => $space['kind'] === 'personal' ? $space['owner_user_id'] : $access['owner_user_id']]);
            $recipients = $this->rotationRecipientDevices($scope, $spaceId, $space['kind'], true);
            $current = array_column($recipients, 'recipientKey', 'deviceId')[$device['deviceId']] ?? null;
            if (($current['claim']['recipientGeneration'] ?? null) !== (int)$row['recipient_generation']) {
                throw new ApiException(404, 'NOT_FOUND', 'No rotation delivery for the current recipient key');
            }

            $root = $this->activeOwnerSigningRoot();
            $root->execute([$device['organizationId'], $access['owner_user_id'], $row['signer_device_id']]);
            $trusted = $root->fetch();
            $record = $this->decodeStoredJson($row['record_json']);
            $signer = Validator::object($record['signer']);
            if (!$trusted || $signer['keyId'] !== $trusted['signing_key_id'] ||
                $signer['generation'] !== (int)$trusted['key_generation'] || $signer['deviceId'] !== $row['signer_device_id']) {
                throw new ApiException(409, 'ROTATION_SIGNER_CHANGED', 'The rotation signing key is no longer trusted');
            }
            $history = $this->pdo->prepare('SELECT t.rotation_approval_json, r.record_json, r.signature
                FROM owner_transfers t JOIN vault_rotation_operations r
                    ON r.organization_id = t.organization_id AND r.operation_id = t.transfer_id
                WHERE t.organization_id = ? AND t.rotation_approval_json IS NOT NULL
                ORDER BY t.rotation_generation');
            $history->execute([$device['organizationId']]);
            $approvals = array_map(fn(array $entry): array => $this->decodeStoredJson($entry['rotation_approval_json']) + [
                'rotation' => ['record' => $this->decodeStoredJson($entry['record_json']), 'signature' => $entry['signature']],
            ], $history->fetchAll());

            return ['deviceId' => $device['deviceId'], 'recipientGeneration' => (int)$row['recipient_generation'],
                'ownerApprovals' => $approvals,
                'revision' => (int)$row['revision'], 'body' => $this->decodeStoredJson($row['envelope_json']),
                'delivery' => $this->decodeStoredJson($row['encrypted_json']),
                'signed' => ['record' => $record, 'signature' => $row['signature']],
                'trustedSigner' => ['deviceId' => $row['signer_device_id'], 'keyId' => $trusted['signing_key_id'],
                    'generation' => (int)$trusted['key_generation'], 'publicKey' => $trusted['public_key_base64url']]];
        });
        $this->respond($result);
    }

    private function runOrganizationKeyRotation(array $owner, array $request, ?array $signed, ?string $previousOwnerId = null): array
    {
        $this->onlyKeys($request, ['spaces', 'management', 'trust']);
        $spaces = $this->parseRotationSpaces($request['spaces'] ?? null);
        return $this->commitKeyRotation($owner, $spaces, $request, $signed, $previousOwnerId);
    }

    private function parseRotationSpaces(mixed $list): array
    {
        if (!is_array($list) || !array_is_list($list) || $list === []) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Organization Spaces must be a nonempty list');
        }
        $spaces = [];
        foreach ($list as $candidate) {
            $space = Validator::object($candidate);
            $spaceId = Validator::uuid($space['spaceId'] ?? null, 'spaceId');
            if (isset($spaces[$spaceId])) {
                throw new ApiException(400, 'INVALID_REQUEST', 'Duplicate Space in rotation');
            }
            $spaces[$spaceId] = $space;
        }
        ksort($spaces, SORT_STRING);
        return $spaces;
    }

    private function commitKeyRotation(array $owner, array $spaces, ?array $organizationRotation,
        ?array $signed = null, ?string $previousOwnerId = null, bool $staffRotation = false): array
    {
        $apply = function () use ($owner, $spaces, $organizationRotation, $signed, $previousOwnerId, $staffRotation): array {
            $active = $this->pdo->prepare("SELECT o.encrypted_management_key_json FROM organizations o
                JOIN users u ON u.user_id = o.owner_user_id AND u.organization_id = o.organization_id
                JOIN devices d ON d.user_id = u.user_id
                WHERE o.organization_id = ? AND u.user_id = ? AND d.device_id = ?
                    AND u.role = 'owner' AND u.status = 'active' AND d.scope = 'full' AND d.revoked_at IS NULL
                FOR UPDATE");
            $active->execute([$owner['organizationId'], $owner['userId'], $owner['deviceId']]);
            $oldManagement = $active->fetchColumn();
            if ($oldManagement === false) {
                throw new ApiException(403, 'FORBIDDEN', 'An active full Owner device is required');
            }
            $owner = array_replace($owner, ['role' => 'owner', 'scope' => 'full', 'status' => 'active']);
            $proofSpaces = [];
            $proofBodies = [];
            if ($signed !== null) {
                $root = $this->activeOwnerSigningRoot();
                $root->execute([$owner['organizationId'], $owner['userId'], $owner['deviceId']]);
                $signer = $root->fetch();
                if (!$signer) throw new ApiException(403, 'INVALID_ROTATION_SIGNATURE', 'A verified active Owner signing root is required');
                $replay = $this->pdo->prepare('SELECT device_id, request_hash, record_json FROM vault_rotation_operations
                    WHERE organization_id = ? AND operation_id = ? FOR UPDATE');
                $replay->execute([$owner['organizationId'], $signed['operationId']]);
                $existing = $replay->fetch();
                if ($existing) {
                    if ($existing['device_id'] !== $owner['deviceId'] ||
                        !hash_equals($existing['request_hash'], $signed['requestHash'])) {
                        throw new ApiException(409, 'OPERATION_CONFLICT', 'This rotation operation has already been used');
                    }
                    $stored = $this->decodeStoredJson($existing['record_json']);
                    $result = [];
                    foreach ($stored['spaces'] as $entry) {
                        $space = Validator::object($entry);
                        $result[$space['spaceId']] = $space['body'][1];
                    }
                    return $result;
                }
            }
            if ($staffRotation) {
                $pending = $this->pendingStaffRotationSpaces($owner['organizationId'], $signed['operationId'], true);
                $revisions = array_map(static fn(array $row): int => (int)$row['revision'], array_column($pending, null, 'space_id'));
                if ($revisions === [] || $revisions !== array_column($spaces, 'revision', 'spaceId')) {
                    throw new ApiException(409, 'REVISION_CONFLICT', 'Pending shared Vault key rotation changed');
                }
            } elseif ($organizationRotation !== null) {
                $all = $this->pdo->prepare('SELECT space_id FROM spaces WHERE organization_id = ? ORDER BY space_id FOR UPDATE');
                $all->execute([$owner['organizationId']]);
                if ($all->fetchAll(PDO::FETCH_COLUMN) !== array_keys($spaces)) {
                    throw new ApiException(409, 'REVISION_CONFLICT', 'Organization Spaces changed');
                }
                $this->rotateManagementKey($owner, $oldManagement, Validator::object($organizationRotation['management'] ?? null), $previousOwnerId);
            } else {
                $spaces = ['shared' => $spaces['shared'], 'personal' => $spaces['personal']];
            }

            $now = $this->now();
            $result = [];
            $snapshotsTable = $staffRotation ? 'staff_key_rotation_snapshots' : 'vault_rotation_snapshots';
            $deliveriesTable = $staffRotation ? 'staff_key_rotation_deliveries' : 'vault_rotation_deliveries';
            foreach ($spaces as $key => $candidate) {
                $spaceId = Validator::uuid($candidate['spaceId'], 'spaceId');
                $row = $this->accessibleSpace($spaceId, $owner, false, true);
                $kind = $row['kind'];
                if (!$staffRotation && $kind === 'shared') $this->assertSharedKeyRotationNotPending($spaceId);
                if ($staffRotation ? $kind !== 'shared' : ($organizationRotation === null && ($kind !== $key ||
                    ($kind === 'personal' && $row['owner_user_id'] !== $owner['userId'])))) {
                    throw new ApiException(404, 'NOT_FOUND', 'Space not found');
                }
                $revision = (int)$row['revision'];
                if ($revision !== $candidate['revision']) {
                    throw new ApiException(409, 'REVISION_CONFLICT', 'Space has a newer revision', $revision);
                }
                $recipientScope = $kind === 'personal'
                    ? array_replace($owner, ['userId' => $row['owner_user_id']]) : $owner;
                $current = $this->rotationRecipientDevices($recipientScope, $spaceId, $kind, true);
                $proofs = static fn(array $devices): array => array_map(static function (mixed $entry): array {
                    $device = Validator::object($entry);
                    return ['deviceId' => $device['deviceId'] ?? null, 'userId' => $device['userId'] ?? null,
                        'recipientKey' => $device['recipientKey'] ?? null];
                }, $devices);
                if (!is_array($candidate['devices'] ?? null) ||
                    Validator::canonicalJsonValue($proofs($current)) !== Validator::canonicalJsonValue($proofs($candidate['devices']))) {
                    throw new ApiException(409, 'REVISION_CONFLICT', 'Space recipients changed');
                }
                $unprepared = array_column(array_filter($current,
                    static fn(array $device): bool => $device['recipientKey'] === null), 'deviceId');
                $excluded = $candidate['excludedDeviceIds'] ?? null;
                if (!is_array($excluded) || !array_is_list($excluded)) {
                    throw new ApiException(400, 'INVALID_REQUEST', 'Excluded devices must be a list');
                }
                sort($unprepared, SORT_STRING);
                sort($excluded, SORT_STRING);
                if ($unprepared !== $excluded) {
                    throw new ApiException(409, 'REVISION_CONFLICT', 'Space recipients require registered keys or explicit exclusion');
                }
                $encrypted = Validator::envelope($candidate['envelope'], $spaceId, $this->config->maxEnvelopeBytes, $revision + 1);
                $previous = json_decode($row['envelope_json'], true, 512, JSON_THROW_ON_ERROR);
                $next = json_decode($encrypted['json'], true, 512, JSON_THROW_ON_ERROR);
                $oldWraps = array_column($previous['wrappedKeys'], 'ciphertext');
                if ($next['formatVersion'] !== 2 || $next['vaultId'] !== $previous['vaultId'] ||
                    $next['payload']['ciphertext'] === $previous['payload']['ciphertext'] ||
                    array_intersect($oldWraps, array_column($next['wrappedKeys'], 'ciphertext')) !== []) {
                    throw new ApiException(400, 'INVALID_REQUEST', 'Key rotation requires a new encrypted payload and wraps for the same vault');
                }
                $requiredWraps = ['organization-management' => $owner['organizationId']];
                Validator::assertRotationRecipientProofsRetained($previous['wrappedKeys'], $next['wrappedKeys']);
                if ($kind === 'shared' || $row['owner_user_id'] === $owner['userId']) {
                    $requiredWraps['user'] = $owner['userId'];
                }
                if (($previousOwnerId !== null || $staffRotation) && count($next['wrappedKeys']) !== count($requiredWraps)) {
                    throw new ApiException(400, 'INVALID_REQUEST', 'Unexpected key wrap in rotation');
                }
                foreach ($requiredWraps as $type => $id) {
                    $matching = array_values(array_filter($next['wrappedKeys'],
                        static fn(array $wrap): bool => $wrap['recipientType'] === $type && $wrap['recipientId'] === $id));
                    if (count($matching) !== 1) {
                        throw new ApiException(400, 'INVALID_REQUEST', 'Required key wrap is missing or duplicated');
                    }
                    Validator::unlockWrappedKey($matching[0], $type, $id);
                }
                $deliveryList = $candidate['deliveries'] ?? null;
                if (!is_array($deliveryList) || !array_is_list($deliveryList)) {
                    throw new ApiException(400, 'INVALID_REQUEST', 'Key deliveries must be a list');
                }
                $generations = [];
                $recipientUsers = [];
                foreach ($current as $device) {
                    if ($device['recipientKey'] !== null) {
                        $generations[$device['deviceId']] = $device['recipientKey']['claim']['recipientGeneration'];
                        $recipientUsers[$device['deviceId']] = $device['userId'];
                    }
                }
                $deliveries = [];
                foreach ($deliveryList as $raw) {
                    $delivery = Validator::object($raw);
                    $this->onlyKeys($delivery, ['deviceId', 'recipientGeneration', 'senderPublicKey', 'salt', 'iv', 'ciphertext']);
                    $deviceId = Validator::uuid($delivery['deviceId'] ?? null, 'delivery.deviceId');
                    $generation = $generations[$deviceId] ?? null;
                    if ($generation === null || $generation !== ($delivery['recipientGeneration'] ?? null) ||
                        !VaultRecipientKeyProof::isValidPublicKey($delivery['senderPublicKey'] ?? null)) {
                        throw new ApiException(400, 'INVALID_REQUEST', 'Invalid key delivery or recipient generation');
                    }
                    $deliveries[$deviceId] = [$generation, json_encode([
                        'senderPublicKey' => $delivery['senderPublicKey'],
                        'salt' => $this->base64UrlBytes($delivery['salt'] ?? null, 32, 'delivery.salt'),
                        'iv' => $this->base64UrlBytes($delivery['iv'] ?? null, 12, 'delivery.iv'),
                        'ciphertext' => $this->base64UrlBytes($delivery['ciphertext'] ?? null, 48, 'delivery.ciphertext'),
                    ], JSON_THROW_ON_ERROR)];
                    unset($generations[$deviceId]);
                }
                if ($generations !== []) {
                    throw new ApiException(400, 'INVALID_REQUEST', 'Missing key delivery for an eligible device');
                }
                if ($signed !== null) {
                    $proofBodies[$spaceId] = $encrypted['json'];
                    $signedDeliveries = [];
                    foreach ($deliveries as $id => [$generation, $json]) {
                        $parts = array_values($this->decodeStoredJson($json));
                        $signedDeliveries[] = [$recipientUsers[$id], $id, $generation, VaultRotationProof::digest($parts)];
                    }
                    $proofSpaces[] = ['spaceId' => $spaceId, 'body' => [$revision, $revision + 1, VaultRotationProof::digest($next)],
                        'deliveries' => $signedDeliveries, 'excludedDeviceIds' => $excluded];
                }

                $updated = $this->writeSpaceRevision($owner['deviceId'], $spaceId, $revision, $encrypted, $now);
                $delete = $this->pdo->prepare("DELETE FROM $deliveriesTable WHERE space_id = ?");
                $delete->execute([$spaceId]);
                $deliver = $this->pdo->prepare("INSERT INTO $deliveriesTable
                    (space_id, revision, device_id, recipient_generation, encrypted_json) VALUES (?, ?, ?, ?, ?)");
                foreach ($deliveries as $deviceId => [$generation, $json]) {
                    $deliver->execute([$spaceId, $updated, $deviceId, $generation, $json]);
                }
                $record = $this->pdo->prepare('INSERT INTO vault_rotation_exclusions
                    (space_id, revision, device_id, excluded_by_device_id, excluded_at) VALUES (?, ?, ?, ?, ?)');
                foreach ($unprepared as $deviceId) {
                    $record->execute([$spaceId, $updated, $deviceId, $owner['deviceId'], $now]);
                }
                $result[$key] = $updated;
            }
            if ($organizationRotation !== null) {
                $this->rotateUseOnlyTrustRegistry($owner['organizationId'], $organizationRotation['trust'] ?? null);
            }
            if ($signed !== null) {
                $management = $staffRotation ? null : Validator::object($organizationRotation['management']);
                $trust = isset($organizationRotation['trust']) ? Validator::object($organizationRotation['trust']) : null;
                $record = [
                    'operationId' => $signed['operationId'], 'organizationId' => $owner['organizationId'],
                    'signer' => ['deviceId' => $owner['deviceId'], 'keyId' => $signer['signing_key_id'], 'generation' => (int)$signer['key_generation']],
                    'management' => $management === null ? null : [$management['expectedGeneration'], $management['expectedGeneration'] + 1,
                        VaultRotationProof::digest(Validator::object($management['wrappedKey']))],
                    'trust' => $trust === null ? null : [$trust['revision'] - 1, $trust['revision'], VaultRotationProof::digest($trust)],
                    'spaces' => $proofSpaces,
                ];
                VaultRotationProof::verify($record, $signed['signature'], $signer['public_key_base64url']);
                if ($previousOwnerId !== null &&
                    Security::sha256Base64Url(VaultRotationProof::recordBytes($record)) !== $signed['requestHash']) {
                    throw new ApiException(409, 'REVISION_CONFLICT', 'Owner approval does not match the rotation');
                }
                $insert = $this->pdo->prepare('INSERT INTO vault_rotation_operations
                    (organization_id, operation_id, device_id, request_hash, record_json, signature) VALUES (?, ?, ?, ?, ?, ?)');
                $insert->execute([$owner['organizationId'], $signed['operationId'], $owner['deviceId'], $signed['requestHash'],
                    json_encode($record, JSON_THROW_ON_ERROR), $signed['signature']]);
                $snapshot = $this->pdo->prepare("INSERT INTO $snapshotsTable
                    (space_id, organization_id, operation_id, revision, envelope_json) VALUES (?, ?, ?, ?, ?)
                    ON DUPLICATE KEY UPDATE operation_id = VALUES(operation_id), revision = VALUES(revision),
                        envelope_json = VALUES(envelope_json)");
                foreach ($result as $spaceId => $revision) {
                    $snapshot->execute([$spaceId, $owner['organizationId'], $signed['operationId'], $revision, $proofBodies[$spaceId]]);
                }
                if ($staffRotation) {
                    $clear = $this->pdo->prepare('DELETE FROM pending_shared_key_rotations WHERE space_id = ? AND operation_id = ?');
                    foreach (array_keys($result) as $spaceId) $clear->execute([$spaceId, $signed['operationId']]);
                }
            }
            return $result;
        };
        if ($previousOwnerId !== null) return $apply();
        // Keep the eligibility ranges locked as well as existing recipients until commit.
        $this->pdo->exec('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
        return $this->transaction($apply);
    }

    private function rotateManagementKey(array $owner, string $stored, array $candidate, ?string $previousOwnerId): void
    {
        $this->onlyKeys($candidate, ['expectedGeneration', 'wrappedKey']);
        $expected = $this->unsignedSafeIntegerValue($candidate['expectedGeneration'] ?? null, 'expectedGeneration');
        $old = Validator::unlockWrappedKey($this->decodeStoredJson($stored), 'user', $previousOwnerId ?? $owner['userId']);
        $generation = Validator::wrappedKeyGeneration($old);
        if ($generation !== $expected) {
            throw new ApiException(409, 'REVISION_CONFLICT', 'Company management key has a newer generation', $generation);
        }
        $replacement = Validator::unlockWrappedKey($candidate['wrappedKey'] ?? null, 'user', $owner['userId']);
        if ($generation >= 9007199254740991 || Validator::wrappedKeyGeneration($replacement) !== $generation + 1 ||
            $replacement['ciphertext'] === $old['ciphertext']) {
            throw new ApiException(400, 'INVALID_REQUEST', 'A new company management key wrap is required');
        }
        $update = $this->pdo->prepare('UPDATE organizations SET encrypted_management_key_json = ? WHERE organization_id = ?');
        $update->execute([json_encode($replacement, JSON_THROW_ON_ERROR), $owner['organizationId']]);
    }

    private function rotateUseOnlyTrustRegistry(string $organizationId, mixed $candidate): void
    {
        $read = $this->pdo->prepare('SELECT revision, ciphertext FROM use_only_trust_registries WHERE organization_id = ? FOR UPDATE');
        $read->execute([$organizationId]);
        $stored = $read->fetch();
        if ($candidate === null && !$stored) return;
        if ($candidate === null) {
            throw new ApiException(409, 'REVISION_CONFLICT', 'Use-only trust registry must be rotated');
        }
        $next = Validator::object($candidate);
        $this->onlyKeys($next, ['revision', 'iv', 'ciphertext']);
        $revision = $this->unsignedSafeIntegerValue($next['revision'] ?? null, 'trust.revision', 1);
        $current = $stored ? (int)$stored['revision'] : 0;
        if ($revision - 1 !== $current) {
            throw new ApiException(409, 'REVISION_CONFLICT', 'Trust registry revision changed', $current);
        }
        $iv = $this->base64UrlBytes($next['iv'] ?? null, 12, 'trust.iv');
        $ciphertext = Validator::requiredString($next, 'ciphertext', 1_000_000);
        if ((Security::decodedBase64UrlLength($ciphertext) ?? 0) < 16 ||
            ($stored && $ciphertext === $stored['ciphertext'])) {
            throw new ApiException(400, 'INVALID_REQUEST', 'A new encrypted trust registry is required');
        }
        $this->saveUseOnlyTrustRegistry($organizationId, $revision, $iv, $ciphertext);
    }

    /** Reads current full devices for a Space already checked to belong to this Owner. */
    private function rotationRecipientDevices(array $owner, string $spaceId, string $kind, bool $forUpdate = false): array
    {
        $read = $this->pdo->prepare("SELECT d.device_id, d.name, u.user_id, r.signing_key_id, r.signing_generation,
            r.recipient_generation, r.recipient_public_key, r.signature, k.public_key_base64url,
            v.signing_key_id AS revoked_signing_key_id
            FROM devices d JOIN users u ON u.user_id = d.user_id
            LEFT JOIN space_members m ON m.space_id = ? AND m.user_id = u.user_id
            LEFT JOIN vault_recipient_keys r ON r.device_id = d.device_id AND r.user_id = u.user_id
                AND r.organization_id = u.organization_id
            LEFT JOIN device_signing_keys k ON k.device_id = d.device_id AND k.user_id = u.user_id
                AND k.organization_id = u.organization_id AND k.signing_key_id = r.signing_key_id
                AND k.key_generation = r.signing_generation
            LEFT JOIN signing_key_revocations v ON v.user_id = k.user_id AND v.signing_key_id = k.signing_key_id
            WHERE u.organization_id = ? AND u.status = 'active' AND d.scope = 'full' AND d.revoked_at IS NULL
                AND (u.user_id = ? OR (? = 'shared' AND m.user_id IS NOT NULL))
            ORDER BY u.user_id, d.device_id" . ($forUpdate ? ' FOR UPDATE' : ''));
        $read->execute([$spaceId, $owner['organizationId'], $owner['userId'], $kind]);
        $devices = [];
        foreach ($read->fetchAll() as $row) {
            $device = ['deviceId' => $row['device_id'], 'userId' => $row['user_id'], 'deviceName' => $row['name']];
            $claim = [
                'organizationId' => $owner['organizationId'],
                'userId' => $device['userId'],
                'deviceId' => $device['deviceId'],
                'signingKeyId' => $row['signing_key_id'],
                'signingGeneration' => (int)$row['signing_generation'],
                'recipientGeneration' => (int)$row['recipient_generation'],
                'recipientPublicKey' => $row['recipient_public_key'],
            ];
            $key = $row['signing_generation'] !== null && $row['revoked_signing_key_id'] === null &&
                is_string($row['public_key_base64url'])
                ? $this->confirmedRecipientSigningKey(array_replace($owner, $device)) : null;
            $valid = $key !== null && $key === $row['public_key_base64url'] &&
                VaultRecipientKeyProof::verify($claim, $row['signature'],
                    array_replace($claim, ['signingGeneration' => 1, 'signingPublicKey' => $key]));
            $devices[] = $device + ['recipientKey' => $valid
                ? ['claim' => $claim, 'signingPublicKey' => $key, 'signature' => $row['signature']] : null];
        }
        return $devices;
    }

    private function getManagementUnlockWrap(): void
    {
        $device = $this->ownerOnly();
        $query = $this->pdo->prepare('SELECT encrypted_management_key_json FROM organizations
            WHERE organization_id = ? AND owner_user_id = ?');
        $query->execute([$device['organizationId'], $device['userId']]);
        $row = $query->fetch();
        if (!$row) throw new ApiException(404, 'NOT_FOUND', 'Resource not found');
        $wrapped = Validator::unlockWrappedKey(
            $this->decodeStoredJson((string)$row['encrypted_management_key_json']), 'user', $device['userId']);
        $generation = Validator::wrappedKeyGeneration($wrapped);
        header('ETag: "' . $generation . '"');
        $this->respond(['wrappedManagementKey' => $wrapped]);
    }

    private function putUnlockKeyWraps(): void
    {
        $device = $this->authenticate();
        $body = $this->body();
        $this->onlyKeys($body, ['shared', 'personal', 'management']);
        $candidates = [];
        foreach (['shared', 'personal'] as $kind) {
            $value = Validator::object($body[$kind] ?? null);
            $this->onlyKeys($value, ['spaceId', 'expectedGeneration', 'wrappedKey', 'expectedRevision', 'syncRevision']);
            $candidates[$kind] = [
                'spaceId' => Validator::uuid($value['spaceId'] ?? null, "{$kind}.spaceId"),
                'expectedGeneration' => $this->unsignedSafeIntegerValue(
                    $value['expectedGeneration'] ?? null, "{$kind}.expectedGeneration"),
                'wrappedKey' => Validator::rewrappedUnlockKey(
                    $value['wrappedKey'] ?? null, 'user', $device['userId']),
                'expectedRevision' => $value['expectedRevision'] ?? null,
                'syncRevision' => $value['syncRevision'] ?? null,
                'hasSyncRevision' => array_key_exists('expectedRevision', $value) || array_key_exists('syncRevision', $value),
            ];
        }
        $management = null;
        if ($device['role'] === 'owner') {
            $value = Validator::object($body['management'] ?? null);
            $this->onlyKeys($value, ['expectedGeneration', 'wrappedKey']);
            $management = [
                'expectedGeneration' => $this->unsignedSafeIntegerValue(
                    $value['expectedGeneration'] ?? null, 'management.expectedGeneration'),
                'wrappedKey' => Validator::rewrappedUnlockKey(
                    $value['wrappedKey'] ?? null, 'user', $device['userId']),
            ];
        } elseif (array_key_exists('management', $body)) {
            throw new ApiException(403, 'FORBIDDEN', 'Only the Owner may replace the management key wrap');
        }
        $now = $this->now();
        $result = $this->transaction(function () use ($device, $candidates, $management, $now): array {
            $prepared = [];
            $kdfJson = null;
            foreach (['shared', 'personal'] as $kind) {
                $candidate = $candidates[$kind];
                // Reading is enough: only this user's own wrap is replaced below, never the Space's content or others' wraps.
                $row = $this->accessibleSpace($candidate['spaceId'], $device, false, true);
                if ($row['kind'] !== $kind || ($kind === 'personal' && $row['owner_user_id'] !== $device['userId'])) {
                    throw new ApiException(404, 'NOT_FOUND', 'Space not found');
                }
                $envelope = $this->decodeStoredJson((string)$row['envelope_json']);
                $index = null;
                $currentWrap = null;
                foreach (($envelope['wrappedKeys'] ?? []) as $candidateIndex => $wrapped) {
                    $item = Validator::object($wrapped);
                    if (($item['recipientType'] ?? null) === 'user' && ($item['recipientId'] ?? null) === $device['userId']) {
                        if ($index !== null) throw new ApiException(400, 'INVALID_REQUEST', 'Duplicate user key wrap');
                        $index = $candidateIndex;
                        $currentWrap = Validator::unlockWrappedKey($item, 'user', $device['userId']);
                    }
                }
                if ($index === null || $currentWrap === null) {
                    throw new ApiException(400, 'INVALID_REQUEST', 'Current user key wrap is missing');
                }
                $currentGeneration = Validator::wrappedKeyGeneration($currentWrap);
                if ($currentGeneration !== $candidate['expectedGeneration']) {
                    throw new ApiException(409, 'REVISION_CONFLICT', 'User key wrap has a newer generation', $currentGeneration);
                }
                $replacement = $candidate['wrappedKey'];
                Validator::assertRecipientProofRetained($currentWrap, $replacement);
                if ($currentGeneration >= 9_007_199_254_740_991 ||
                    Validator::wrappedKeyGeneration($replacement) !== $currentGeneration + 1 ||
                    !array_key_exists('kdf', $replacement)) {
                    throw new ApiException(400, 'INVALID_REQUEST', 'User key wrap generation must increase by one with a KDF');
                }
                $candidateKdf = json_encode($replacement['kdf'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
                if ($kdfJson !== null && !hash_equals($kdfJson, $candidateKdf)) {
                    throw new ApiException(400, 'INVALID_REQUEST', 'Unlock key wraps must use one KDF');
                }
                $kdfJson = $candidateKdf;
                $envelope['wrappedKeys'][$index] = $replacement;
                $revision = (int)$row['revision'];
                if (($envelope['formatVersion'] ?? null) === 2) {
                    if (!$candidate['hasSyncRevision']) {
                        throw new ApiException(426, 'INCOMPATIBLE_CLIENT', '更新してください');
                    }
                    $expectedRevision = $this->unsignedSafeIntegerValue($candidate['expectedRevision'], 'expectedRevision');
                    if ($expectedRevision < 1) {
                        throw new ApiException(400, 'INVALID_REQUEST', 'Expected Space revision is required');
                    }
                    if ($expectedRevision !== $revision) {
                        throw new ApiException(409, 'REVISION_CONFLICT', 'Space has a newer revision', $revision);
                    }
                    $envelope['syncRevision'] = $candidate['syncRevision'];
                } elseif ($candidate['hasSyncRevision']) {
                    throw new ApiException(400, 'INVALID_REQUEST', 'Envelope sync revision requires v2');
                }
                $encrypted = Validator::envelope($envelope, $candidate['spaceId'], $this->config->maxEnvelopeBytes,
                    $revision < PHP_INT_MAX ? $revision + 1 : null);
                $prepared[$kind] = ['row' => $row, 'encrypted' => $encrypted,
                    'generation' => $currentGeneration + 1];
            }

            $managementPrepared = null;
            if ($management !== null) {
                $query = $this->pdo->prepare('SELECT encrypted_management_key_json FROM organizations
                    WHERE organization_id = ? AND owner_user_id = ? FOR UPDATE');
                $query->execute([$device['organizationId'], $device['userId']]);
                $row = $query->fetch();
                if (!$row) throw new ApiException(404, 'NOT_FOUND', 'Resource not found');
                $current = Validator::unlockWrappedKey(
                    $this->decodeStoredJson((string)$row['encrypted_management_key_json']), 'user', $device['userId']);
                $currentGeneration = Validator::wrappedKeyGeneration($current);
                if ($currentGeneration !== $management['expectedGeneration']) {
                    throw new ApiException(409, 'REVISION_CONFLICT', 'Management key wrap has a newer generation', $currentGeneration);
                }
                $replacement = $management['wrappedKey'];
                if ($currentGeneration >= 9_007_199_254_740_991 ||
                    Validator::wrappedKeyGeneration($replacement) !== $currentGeneration + 1 ||
                    !array_key_exists('kdf', $replacement)) {
                    throw new ApiException(400, 'INVALID_REQUEST', 'Management key wrap generation must increase by one with a KDF');
                }
                $candidateKdf = json_encode($replacement['kdf'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
                if ($kdfJson === null || !hash_equals($kdfJson, $candidateKdf)) {
                    throw new ApiException(400, 'INVALID_REQUEST', 'Unlock key wraps must use one KDF');
                }
                $managementPrepared = ['row' => $row, 'wrapped' => $replacement,
                    'json' => json_encode($replacement, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR),
                    'generation' => $currentGeneration + 1];
            }

            $response = ['spaces' => []];
            foreach (['shared', 'personal'] as $kind) {
                $preparedSpace = $prepared[$kind];
                $row = $preparedSpace['row'];
                if ($kind === 'shared') $this->assertSharedKeyRotationNotPending((string)$row['space_id']);
                $encrypted = $preparedSpace['encrypted'];
                $revision = (int)$row['revision'];
                $nextRevision = $revision + 1;
                $update = $this->pdo->prepare('UPDATE spaces SET revision = ?, envelope_json = ?, payload_hash = ?,
                    envelope_hash = ?, updated_at = ?, updated_by_device_id = ? WHERE space_id = ? AND revision = ?');
                $update->execute([$nextRevision, $encrypted['json'], $encrypted['payloadHash'], $encrypted['envelopeHash'],
                    $now, $device['deviceId'], $row['space_id'], $revision]);
                if ($update->rowCount() !== 1) throw new ApiException(409, 'REVISION_CONFLICT', 'Space changed during unlock key update');
                $insert = $this->pdo->prepare('INSERT INTO space_revisions
                    (space_id, revision, envelope_json, payload_hash, envelope_hash, created_at, device_id)
                    VALUES (?, ?, ?, ?, ?, ?, ?)');
                $insert->execute([$row['space_id'], $nextRevision, $encrypted['json'], $encrypted['payloadHash'],
                    $encrypted['envelopeHash'], $now, $device['deviceId']]);
                $oldestRetained = max(1, $nextRevision - $this->config->revisionRetention + 1);
                $delete = $this->pdo->prepare('DELETE FROM space_revisions WHERE space_id = ? AND revision < ?');
                $delete->execute([$row['space_id'], $oldestRetained]);
                $response['spaces'][$kind] = ['revision' => $nextRevision,
                    'generation' => $preparedSpace['generation']];
            }
            if ($managementPrepared !== null) {
                $update = $this->pdo->prepare('UPDATE organizations SET encrypted_management_key_json = ?
                    WHERE organization_id = ? AND owner_user_id = ? AND encrypted_management_key_json = ?');
                $update->execute([$managementPrepared['json'], $device['organizationId'], $device['userId'],
                    $managementPrepared['row']['encrypted_management_key_json']]);
                if ($update->rowCount() !== 1) {
                    throw new ApiException(409, 'REVISION_CONFLICT', 'Management key wrap changed during unlock key update');
                }
                $response['managementGeneration'] = $managementPrepared['generation'];
            }
            return $response;
        });
        $this->respond($result);
    }

    private function listRevisions(string $spaceId): void
    {
        $device = $this->authenticate();
        $this->accessibleSpace($spaceId, $device, false);
        $rawAfter = $_GET['after'] ?? '0';
        if (!is_string($rawAfter) || preg_match('/^\d+$/D', $rawAfter) !== 1) {
            throw new ApiException(400, 'INVALID_REQUEST', 'after is invalid');
        }
        $after = (int)$rawAfter;
        $statement = $this->pdo->prepare('SELECT revision, envelope_json, payload_hash, envelope_hash,
            created_at, device_id FROM space_revisions WHERE space_id = ? AND revision > ? ORDER BY revision ASC');
        $statement->execute([$spaceId, $after]);
        $revisions = [];
        while ($row = $statement->fetch()) {
            $json = (string)$row['envelope_json'];
            if (!hash_equals((string)$row['envelope_hash'], Security::sha256Base64Url($json))) {
                throw new ApiException(500, 'INVALID_REQUEST', 'Stored encrypted revision failed integrity verification');
            }
            $revisions[] = [
                'revision' => (int)$row['revision'], 'envelope' => $this->decodeStoredJson($json),
                'payloadHash' => $row['payload_hash'], 'createdAt' => $row['created_at'], 'deviceId' => $row['device_id'],
            ];
        }
        $this->respond(['revisions' => $revisions]);
    }

    private function listOwnerUsers(): void
    {
        $device = $this->ownerOnly();
        $statement = $this->pdo->prepare('SELECT user_id, display_name, email, role, status, created_at
            FROM users WHERE organization_id = ? ORDER BY created_at, user_id');
        $statement->execute([$device['organizationId']]);
        $users = [];
        while ($row = $statement->fetch()) $users[] = [
            'id' => $row['user_id'], 'displayName' => $row['display_name'], 'email' => $row['email'],
            'role' => $row['role'], 'status' => $row['status'], 'createdAt' => $row['created_at'],
        ];
        $this->respond(['users' => $users]);
    }

    private function listMirrorDevices(): void
    {
        $device = $this->ownerOnly();
        $statement = $this->pdo->prepare("SELECT d.device_id, d.name, d.scope, d.created_at, d.revoked_at
            FROM devices d JOIN users u ON u.user_id = d.user_id
            WHERE u.organization_id = ? AND d.scope = 'mirror-read' ORDER BY d.created_at, d.device_id");
        $statement->execute([$device['organizationId']]);
        $devices = [];
        while ($row = $statement->fetch()) $devices[] = [
            'id' => $row['device_id'], 'name' => $row['name'], 'scope' => $row['scope'],
            'createdAt' => $row['created_at'], 'revokedAt' => $row['revoked_at'],
        ];
        $this->respond(['devices' => $devices]);
    }

    private function createMirrorDevice(): void
    {
        $device = $this->ownerOnly();
        $body = $this->body();
        $this->onlyKeys($body, ['name']);
        $name = Validator::requiredString($body, 'name', 128);
        $id = Security::uuidV4();
        $token = 'kvmr_' . Security::secret();
        $createdAt = $this->now();
        $insert = $this->pdo->prepare("INSERT INTO devices
            (device_id, user_id, token_hash, name, scope, created_at)
            VALUES (?, ?, ?, ?, 'mirror-read', ?)");
        $insert->execute([$id, $device['userId'], Security::tokenHash($token), $name, $createdAt]);
        $this->respond([
            'device' => ['id' => $id, 'name' => $name, 'scope' => 'mirror-read',
                'createdAt' => $createdAt, 'revokedAt' => null],
            'token' => $token,
        ], 201);
    }

    private function getStaffProvisioning(string $invitationId): void
    {
        $row = $this->authenticateStaffProvisioning($invitationId, false, true);
        $result = ['invitationId' => $invitationId, 'state' => $row['state'],
            'organizationId' => $row['organization_id'], 'userId' => $row['user_id'], 'expiresAt' => $row['expires_at'],
            'protocolVersion' => (int)$row['staff_protocol_version']];
        if (in_array($row['state'], ['owner-provisioned','staff-wrapped'], true)) {
            $result['ownerPublicKey'] = $row['owner_public_key'];
            $result['encryptedOwnerBundle'] = $this->decodeStoredJson((string)$row['encrypted_owner_bundle_json']);
            $result['senderConfirmation'] = $row['sender_confirmation'];
        }
        if ($row['state'] === 'activated') {
            $result['sharedSpaceId'] = $row['shared_space_id']; $result['personalSpaceId'] = $row['personal_space_id'];
            $result['sharedRevision'] = (int)$row['expected_shared_revision'] + 1;
        }
        $this->respond($result);
    }

    private function getOwnerStaffProvisioning(string $invitationId): void
    {
        $device = $this->ownerOnly(); $row = $this->currentStaffProvisioning($invitationId, false);
        if (!$row || $row['organization_id'] !== $device['organizationId']) throw new ApiException(404,'NOT_FOUND','Staff provisioning not found');
        $this->respond(['invitationId'=>$invitationId,'state'=>$row['state'],'organizationId'=>$row['organization_id'],
            'protocolVersion'=>(int)$row['staff_protocol_version'],'recipientConfirmation'=>$row['recipient_confirmation'],
            'userId'=>$row['user_id'],'expiresAt'=>$row['expires_at'],'newDevice'=>['deviceId'=>$row['device_id'],
            'deviceName'=>$row['device_name'],'clientType'=>$row['client_type'],'publicKey'=>$row['staff_public_key'],
            'staffSigningPublicKey'=>$row['staff_signing_public_key']],
            'sharedSpaceId'=>$row['shared_space_id'],'expectedSharedRevision'=>$row['expected_shared_revision'],
            'personalSpaceId'=>$row['personal_space_id']]);
    }

    private function provisionStaff(string $invitationId): void
    {
        $device=$this->ownerOnly();$body=$this->body();
        $this->onlyKeys($body,['ownerPublicKey','encryptedOwnerBundle','sharedSpaceId','expectedSharedRevision',
            'personalSpaceId','personalManagementWrappedKey','protocolVersion','recipientConfirmation','senderConfirmation']);
        $row=$this->currentStaffProvisioning($invitationId,false);
        if(!$row||$row['organization_id']!==$device['organizationId']||$row['state']!=='key-ready')throw new ApiException(404,'NOT_FOUND','Staff provisioning not found');
        $version = $this->staffProtocolVersion($body['protocolVersion'] ?? 1);
        if ($version !== (int)$row['staff_protocol_version']) throw new ApiException(409, 'INVALID_REQUEST', 'Staff provisioning version changed');
        $senderConfirmation = null;
        if ($version === 2) {
            $this->base64UrlBytes($body['recipientConfirmation'] ?? null, 32, 'recipientConfirmation');
            $this->base64UrlBytes($body['senderConfirmation'] ?? null, 32, 'senderConfirmation');
            if ($body['recipientConfirmation'] !== $row['recipient_confirmation']) {
                throw new ApiException(409, 'INVALID_REQUEST', 'Staff provisioning claim changed');
            }
            $senderConfirmation = $body['senderConfirmation'];
        } elseif (array_key_exists('recipientConfirmation', $body) || array_key_exists('senderConfirmation', $body)) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Version 2 staff confirmations require version 2');
        }
        $ownerPublicKey=$this->p256PublicKey($body['ownerPublicKey']??null,'ownerPublicKey');
        $sharedSpaceId=Validator::uuid($body['sharedSpaceId']??null,'sharedSpaceId');$personalSpaceId=Validator::uuid($body['personalSpaceId']??null,'personalSpaceId');
        $expected=filter_var($body['expectedSharedRevision']??null,FILTER_VALIDATE_INT);
        if($expected===false||(int)$expected<1)throw new ApiException(400,'INVALID_REQUEST','expectedSharedRevision is invalid');
        $find=$this->pdo->prepare("SELECT revision FROM spaces WHERE space_id=? AND organization_id=? AND kind='shared'");$find->execute([$sharedSpaceId,$device['organizationId']]);$shared=$find->fetch();
        if(!$shared||(int)$shared['revision']!==(int)$expected)throw new ApiException(409,'REVISION_CONFLICT','Shared Space has a newer revision',$shared?(int)$shared['revision']:0);
        $exists=$this->pdo->prepare('SELECT 1 FROM spaces WHERE owner_user_id=? OR space_id=?');$exists->execute([$row['user_id'],$personalSpaceId]);if($exists->fetchColumn())throw new ApiException(409,'INVALID_REQUEST','Personal Space already exists');
        $encrypted=$this->encryptedStaffBundleJson($body['encryptedOwnerBundle']??null,$ownerPublicKey,(string)$row['staff_public_key'],$version);
        $management=$this->wrappedKeyJson($body['personalManagementWrappedKey']??null,'organization-management',$device['organizationId']);$now=$this->now();
        $update=$this->pdo->prepare("UPDATE staff_provisionings SET state='owner-provisioned',owner_public_key=?,encrypted_owner_bundle_json=?,shared_space_id=?,expected_shared_revision=?,personal_space_id=?,personal_management_wrap_json=?,owner_provisioned_at=?,sender_confirmation=? WHERE invitation_id=? AND state='key-ready' AND expires_at>?");
        $update->execute([$ownerPublicKey,$encrypted,$sharedSpaceId,(int)$expected,$personalSpaceId,$management,$now,$senderConfirmation,$invitationId,$now]);
        if($update->rowCount()!==1)throw new ApiException(409,'INVALID_REQUEST','Staff provisioning state changed');
        $this->respond(['invitationId'=>$invitationId,'state'=>'owner-provisioned','expiresAt'=>$row['expires_at']]);
    }

    private function submitStaffWrapped(string $invitationId): void
    {
        $row=$this->authenticateStaffProvisioning($invitationId,false);if($row['state']!=='owner-provisioned')throw new ApiException(409,'INVALID_REQUEST','Staff provisioning state changed');
        $body=$this->body();$this->onlyKeys($body,['sharedEnvelope','personalEnvelope']);
        $expected=(int)$row['expected_shared_revision'];
        $shared=Validator::envelope($body['sharedEnvelope']??null,(string)$row['shared_space_id'],$this->config->maxEnvelopeBytes,
            $expected < PHP_INT_MAX ? $expected + 1 : null);
        $personal=Validator::envelope($body['personalEnvelope']??null,(string)$row['personal_space_id'],$this->config->maxEnvelopeBytes,1);
        $find=$this->pdo->prepare("SELECT revision,envelope_json FROM spaces WHERE space_id=? AND kind='shared'");$find->execute([$row['shared_space_id']]);$current=$find->fetch();
        if(!$current||(int)$current['revision']!==$expected)throw new ApiException(409,'REVISION_CONFLICT','Shared Space has a newer revision',$current?(int)$current['revision']:0);
        $sharedObject=$this->decodeStoredJson($shared['json']);$personalObject=$this->decodeStoredJson($personal['json']);
        $this->assertSharedProvisioningUnchanged($sharedObject,$this->decodeStoredJson((string)$current['envelope_json']));
        foreach([[$sharedObject,'user',$row['user_id']],[$sharedObject,'organization-management',$row['organization_id']],[$personalObject,'user',$row['user_id']],[$personalObject,'organization-management',$row['organization_id']]]as$required){if(!$this->hasWrap($required[0],$required[1],(string)$required[2]))throw new ApiException(400,'INVALID_REQUEST','Required encrypted key wraps are missing');}
        $management=(string)$row['personal_management_wrap_json'];$found=false;foreach($personalObject['wrappedKeys']as$item){if(json_encode($item,JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE|JSON_THROW_ON_ERROR)===$management)$found=true;}if(!$found)throw new ApiException(400,'INVALID_REQUEST','Owner recovery wrap was changed');
        $now=$this->now();$update=$this->pdo->prepare("UPDATE staff_provisionings SET state='staff-wrapped',shared_envelope_json=?,personal_envelope_json=?,staff_wrapped_at=? WHERE invitation_id=? AND state='owner-provisioned' AND expires_at>?");$update->execute([$shared['json'],$personal['json'],$now,$invitationId,$now]);if($update->rowCount()!==1)throw new ApiException(409,'INVALID_REQUEST','Staff provisioning state changed');
        $this->respond(['invitationId'=>$invitationId,'state'=>'staff-wrapped','expiresAt'=>$row['expires_at']]);
    }

    private function finalizeStaff(string $invitationId): void
    {
        $device=$this->ownerOnly();$now=$this->now();$result=$this->transaction(function()use($invitationId,$device,$now):array{
            $row=$this->currentStaffProvisioning($invitationId,true);if(!$row||$row['organization_id']!==$device['organizationId']||$row['state']!=='staff-wrapped')throw new ApiException(404,'NOT_FOUND','Staff provisioning not found');
            $find=$this->pdo->prepare("SELECT * FROM spaces WHERE space_id=? AND kind='shared' FOR UPDATE");$find->execute([$row['shared_space_id']]);$current=$find->fetch();$expected=(int)$row['expected_shared_revision'];if(!$current||(int)$current['revision']!==$expected)throw new ApiException(409,'REVISION_CONFLICT','Shared Space has a newer revision',$current?(int)$current['revision']:0);
            $this->assertSharedKeyRotationNotPending((string)$row['shared_space_id']);
            $sharedObject=$this->decodeStoredJson((string)$row['shared_envelope_json']);$this->assertSharedProvisioningUnchanged($sharedObject,$this->decodeStoredJson((string)$current['envelope_json']));
            $shared=Validator::envelope($sharedObject,(string)$row['shared_space_id'],$this->config->maxEnvelopeBytes,
                $expected < PHP_INT_MAX ? $expected + 1 : null);
            $personal=Validator::envelope($this->decodeStoredJson((string)$row['personal_envelope_json']),(string)$row['personal_space_id'],$this->config->maxEnvelopeBytes,1);$next=$expected+1;
            $update=$this->pdo->prepare('UPDATE spaces SET revision=?,envelope_json=?,payload_hash=?,envelope_hash=?,updated_at=?,updated_by_device_id=? WHERE space_id=? AND revision=?');$update->execute([$next,$shared['json'],$shared['payloadHash'],$shared['envelopeHash'],$now,$device['deviceId'],$row['shared_space_id'],$expected]);if($update->rowCount()!==1)throw new ApiException(409,'REVISION_CONFLICT','Shared Space has a newer revision');
            $revision=$this->pdo->prepare('INSERT INTO space_revisions(space_id,revision,envelope_json,payload_hash,envelope_hash,created_at,device_id)VALUES(?,?,?,?,?,?,?)');$revision->execute([$row['shared_space_id'],$next,$shared['json'],$shared['payloadHash'],$shared['envelopeHash'],$now,$device['deviceId']]);
            $member=$this->pdo->prepare("INSERT INTO space_members(space_id,user_id,permission)VALUES(?,?,'write')");$member->execute([$row['shared_space_id'],$row['user_id']]);
            $space=$this->pdo->prepare("INSERT INTO spaces(space_id,organization_id,kind,owner_user_id,revision,envelope_json,payload_hash,envelope_hash,created_at,updated_at,updated_by_device_id)VALUES(?,?,'personal',?,1,?,?,?,?,?,?)");$space->execute([$row['personal_space_id'],$row['organization_id'],$row['user_id'],$personal['json'],$personal['payloadHash'],$personal['envelopeHash'],$now,$now,$device['deviceId']]);
            $revision->execute([$row['personal_space_id'],1,$personal['json'],$personal['payloadHash'],$personal['envelopeHash'],$now,$device['deviceId']]);
            $insert=$this->pdo->prepare("INSERT INTO devices(device_id,user_id,token_hash,name,scope,client_type,created_at)VALUES(?,?,?,?,'full',?,?)");$insert->execute([$row['device_id'],$row['user_id'],$row['provisioning_token_hash'],$row['device_name'],$row['client_type'],$now]);
            $user=$this->pdo->prepare("UPDATE users SET status='active' WHERE user_id=? AND status='invited'");$user->execute([$row['user_id']]);if($user->rowCount()!==1)throw new ApiException(409,'INVALID_REQUEST','Staff account state changed');
            $activate=$this->pdo->prepare("UPDATE staff_provisionings SET state='activated',activated_at=? WHERE invitation_id=? AND state='staff-wrapped' AND expires_at>?");$activate->execute([$now,$invitationId,$now]);if($activate->rowCount()!==1)throw new ApiException(409,'INVALID_REQUEST','Staff provisioning state changed');return['sharedRevision'=>$next,'personalSpaceId'=>$row['personal_space_id']];});
        $this->respond(['invitationId'=>$invitationId,'state'=>'activated']+$result);
    }

    private function suspendStaff(string $userId): void
    {
        $device = $this->ownerOnly(); $now = $this->now();
        $result = $this->transaction(function () use ($userId, $device, $now): array {
            $head = $this->database->lockRevocationHistoryHead($device['organizationId']);
            $device = $this->refreshRevocationActor($device);
            if ($device['role'] !== 'owner') throw new ApiException(403, 'FORBIDDEN', 'Owner access required');
            $find = $this->pdo->prepare('SELECT organization_id,role,status FROM users WHERE user_id=? FOR UPDATE');
            $find->execute([$userId]); $target = $find->fetch();
            if (!$target || $target['organization_id'] !== $device['organizationId'] || $target['role'] === 'owner' ||
                $userId === $device['userId']) throw new ApiException(404, 'NOT_FOUND', 'Staff user not found');
            if ($target['status'] === 'suspended') throw new ApiException(409, 'INVALID_REQUEST', 'Staff user is already suspended');
            if ($head !== null) {
                $devices = $this->pdo->prepare("SELECT device_id FROM devices WHERE user_id = ?
                    AND ((scope = 'full' AND revoked_at IS NULL) OR self_recovery_allowed = 1)
                    ORDER BY device_id FOR UPDATE");
                $devices->execute([$userId]);
                $this->appendRevocationOperation($head, $device, $userId, 'staff-suspend',
                    $devices->fetchAll(PDO::FETCH_COLUMN), []);
            }
            $update = $this->pdo->prepare("UPDATE users SET status='suspended' WHERE user_id=? AND status<>'suspended'");
            $update->execute([$userId]);
            if ($update->rowCount() !== 1) throw new ApiException(409, 'INVALID_REQUEST', 'Staff account state changed');
            $revoke = $this->pdo->prepare("UPDATE devices SET revoked_at=? WHERE user_id=? AND scope='full' AND revoked_at IS NULL");
            $revoke->execute([$now, $userId]);
            $clearRecovery = $this->pdo->prepare('UPDATE devices SET self_recovery_allowed = 0 WHERE user_id = ? AND self_recovery_allowed = 1');
            $clearRecovery->execute([$userId]);
            if ($revoke->rowCount() + $clearRecovery->rowCount() > 0) {
                $state = $this->revocationState($userId);
                $this->advanceRevocationState($userId, $state, (int)$state['minimum_epoch'], $now);
            }
            $current = $this->pdo->prepare('SELECT m.space_id, m.permission, s.kind, s.revision
                FROM space_members m JOIN spaces s USING (space_id)
                WHERE m.user_id = ? AND s.organization_id = ? ORDER BY m.space_id FOR UPDATE');
            $current->execute([$userId, $device['organizationId']]);
            $operationId = Security::uuidV4();
            $pending = $this->pdo->prepare('INSERT INTO pending_shared_key_rotations (space_id, operation_id, revision)
                VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE operation_id = VALUES(operation_id), revision = VALUES(revision)');
            $removedMemberships = [];
            foreach ($current->fetchAll() as $membership) {
                $removedMemberships[] = ['spaceId' => $membership['space_id'], 'permission' => $membership['permission']];
                if ($membership['kind'] === 'shared') {
                    $pending->execute([$membership['space_id'], $operationId, $membership['revision']]);
                }
            }
            $memberships = $this->pdo->prepare('DELETE FROM space_members WHERE user_id=?');
            $memberships->execute([$userId]);
            $details = ['revokedDeviceCount' => $revoke->rowCount(), 'removedMembershipCount' => $memberships->rowCount()];
            $this->recordStaffStatusEvent($device, $userId, 'suspend',
                $details + ['removedMemberships' => $removedMemberships, 'operationId' => $operationId], $now);
            return $details;
        });
        $this->respond(['userId' => $userId, 'status' => 'suspended'] + $result);
    }

    /**
     * Pair of suspendStaff: status back to active and exactly the memberships that suspend removed are restored.
     * Revoked devices stay revoked; the Owner then starts a device pairing for the staff member.
     */
    private function reactivateStaff(string $userId): void
    {
        $device = $this->ownerOnly(); $now = $this->now();
        $result = $this->transaction(function () use ($userId, $device, $now): array {
            $find = $this->pdo->prepare('SELECT organization_id,role,status FROM users WHERE user_id=? FOR UPDATE');
            $find->execute([$userId]); $target = $find->fetch();
            if (!$target || $target['organization_id'] !== $device['organizationId'] || $target['role'] === 'owner' ||
                $userId === $device['userId']) throw new ApiException(404, 'NOT_FOUND', 'Staff user not found');
            if ($target['status'] !== 'suspended') throw new ApiException(409, 'INVALID_REQUEST', 'Staff user is not suspended');
            $update = $this->pdo->prepare("UPDATE users SET status='active' WHERE user_id=? AND status='suspended'");
            $update->execute([$userId]);
            if ($update->rowCount() !== 1) throw new ApiException(409, 'INVALID_REQUEST', 'Staff account state changed');
            $lastSuspend = $this->pdo->prepare("SELECT details_json FROM staff_status_events WHERE user_id=? AND action='suspend'
                ORDER BY created_at DESC, event_id DESC LIMIT 1");
            $lastSuspend->execute([$userId]); $suspendRow = $lastSuspend->fetch();
            $memberships = [];
            if ($suspendRow) {
                $details = json_decode((string)$suspendRow['details_json'], true, 8, JSON_THROW_ON_ERROR);
                $memberships = is_array($details['removedMemberships'] ?? null) ? $details['removedMemberships'] : [];
            } else {
                $provisioning = $this->pdo->prepare("SELECT shared_space_id FROM staff_provisionings
                    WHERE user_id=? AND state='activated' AND shared_space_id IS NOT NULL ORDER BY created_at DESC LIMIT 1");
                $provisioning->execute([$userId]); $provisioned = $provisioning->fetch();
                if ($provisioned) $memberships = [['spaceId' => $provisioned['shared_space_id'], 'permission' => 'write']];
            }
            $space = $this->pdo->prepare('SELECT kind FROM spaces WHERE space_id=? AND organization_id=?');
            $insert = $this->pdo->prepare('INSERT IGNORE INTO space_members (space_id, user_id, permission) VALUES (?, ?, ?)');
            $restored = [];
            foreach ($memberships as $membership) {
                if (!is_array($membership) || !is_string($membership['spaceId'] ?? null)) continue;
                $permission = ($membership['permission'] ?? 'write') === 'read' ? 'read' : 'write';
                $space->execute([$membership['spaceId'], $device['organizationId']]); $row = $space->fetch();
                if (!$row || $row['kind'] !== 'shared') continue;
                $this->assertSharedKeyRotationNotPending($membership['spaceId']);
                $insert->execute([$membership['spaceId'], $userId, $permission]);
                if ($insert->rowCount() === 1) $restored[] = ['spaceId' => $membership['spaceId'], 'permission' => $permission];
            }
            $this->recordStaffStatusEvent($device, $userId, 'reactivate',
                ['restoredMembershipCount' => count($restored), 'restoredMemberships' => $restored], $now);
            return ['restoredMembershipCount' => count($restored)];
        });
        $this->respond(['userId' => $userId, 'status' => 'active'] + $result + ['pairingRequired' => true]);
    }

    private function listStaffStatusEvents(string $userId): void
    {
        $device = $this->ownerOnly();
        $find = $this->pdo->prepare('SELECT organization_id FROM users WHERE user_id=?');
        $find->execute([$userId]); $target = $find->fetch();
        if (!$target || $target['organization_id'] !== $device['organizationId']) throw new ApiException(404, 'NOT_FOUND', 'Staff user not found');
        $select = $this->pdo->prepare("SELECT event_id, action, actor_user_id, actor_device_id, details_json, created_at
            FROM staff_status_events WHERE user_id = ?
            UNION ALL SELECT p.pairing_id, 'device-recovery', d.user_id, p.initiated_by_device_id,
                JSON_OBJECT('deviceId', p.new_device_id), p.completed_at
            FROM device_pairings p JOIN devices d ON d.device_id = p.initiated_by_device_id
            WHERE p.user_id = ? AND p.state = 'completed' AND p.recovery_approval_json IS NOT NULL
            ORDER BY created_at, event_id");
        $select->execute([$userId, $userId]);
        $events = [];
        foreach ($select->fetchAll() as $row) {
            $events[] = ['id' => $row['event_id'], 'action' => $row['action'], 'actorUserId' => $row['actor_user_id'],
                'actorDeviceId' => $row['actor_device_id'],
                'details' => json_decode((string)$row['details_json'], true, 8, JSON_THROW_ON_ERROR), 'createdAt' => $row['created_at']];
        }
        $this->respond(['userId' => $userId, 'events' => $events]);
    }

    /** @param array{deviceId:string,userId:string,organizationId:string} $actor */
    private function recordStaffStatusEvent(array $actor, string $userId, string $action, array $details, string $now): void
    {
        $insert = $this->pdo->prepare('INSERT INTO staff_status_events
            (event_id, organization_id, user_id, action, actor_user_id, actor_device_id, details_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
        $insert->execute([Security::uuidV4(), $actor['organizationId'], $userId, $action, $actor['userId'], $actor['deviceId'],
            json_encode($details, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), $now]);
    }

    private function startOwnerTransfer(): void
    {
        $device = $this->ownerOnly(); $body = $this->body(); $this->onlyKeys($body, ['targetUserId','ownerPublicKey']);
        $ownerPublicKey = $this->p256PublicKey($body['ownerPublicKey'] ?? null, 'ownerPublicKey');
        $targetUserId = Validator::uuid($body['targetUserId'] ?? null, 'targetUserId');
        $targetQuery = $this->pdo->prepare('SELECT organization_id,role,status FROM users WHERE user_id=?');
        $targetQuery->execute([$targetUserId]); $target = $targetQuery->fetch();
        if (!$target || $target['organization_id'] !== $device['organizationId'] || $target['status'] !== 'active' ||
            !in_array($target['role'], ['member','manager'], true)) throw new ApiException(404, 'NOT_FOUND', 'Transfer target not found');
        $full = $this->pdo->prepare("SELECT 1 FROM devices WHERE user_id=? AND scope='full' AND revoked_at IS NULL LIMIT 1");
        $full->execute([$targetUserId]); if (!$full->fetchColumn()) throw new ApiException(409, 'INVALID_REQUEST', 'Transfer target has no active full device');
        $active = $this->pdo->prepare("SELECT 1 FROM owner_transfers WHERE organization_id=?
            AND state IN('pending','target-ready','owner-provisioned','target-wrapped') AND expires_at>? LIMIT 1");
        $active->execute([$device['organizationId'], $this->now()]);
        if ($active->fetchColumn()) throw new ApiException(409, 'INVALID_REQUEST', 'An Owner transfer is already in progress');
        $transferId = Security::uuidV4(); $transferCode = Security::secret(); $now = $this->now(); $expiresAt = $this->afterMinutes(15);
        $insert = $this->pdo->prepare("INSERT INTO owner_transfers(transfer_id,organization_id,old_owner_user_id,
            target_user_id,initiated_by_device_id,code_hash,state,expires_at,created_at,owner_public_key)VALUES(?,?,?,?,?,?,'pending',?,?,?)");
        $insert->execute([$transferId,$device['organizationId'],$device['userId'],$targetUserId,$device['deviceId'],
            Security::tokenHash($transferCode),$expiresAt,$now,$ownerPublicKey]);
        $this->respond(['transferId'=>$transferId,'transferCode'=>$transferCode,'organizationId'=>$device['organizationId'],
            'oldOwnerUserId'=>$device['userId'],'targetUserId'=>$targetUserId,'expiresAt'=>$expiresAt], 201);
    }

    private function joinOwnerTransfer(string $transferId): void
    {
        $device = $this->authenticate(); if ($device['scope'] !== 'full') throw new ApiException(403,'FORBIDDEN','Full device scope is required');
        $body = $this->body();
        $this->onlyKeys($body, ['transferCode','targetPublicKey','targetDeviceId','targetDeviceName','recipientConfirmation','targetSigningKey']);
        $code = Validator::requiredString($body, 'transferCode', 128);
        $publicKey = $this->p256PublicKey($body['targetPublicKey'] ?? null, 'targetPublicKey');
        $deviceId = Validator::uuid($body['targetDeviceId'] ?? null, 'targetDeviceId');
        $deviceName = Validator::requiredString($body, 'targetDeviceName', 128);
        $confirmation = $this->base64UrlBytes($body['recipientConfirmation'] ?? null, 32, 'recipientConfirmation');
        $value = Validator::object($body['targetSigningKey'] ?? null);
        $this->onlyKeys($value, ['keyId', 'generation', 'publicKey']);
        if (($value['generation'] ?? null) !== 1 || $deviceId !== $device['deviceId']) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Successor signing key must belong to this device');
        }
        $signingKey = ['keyId' => Validator::uuid($value['keyId'] ?? null, 'targetSigningKey.keyId'), 'generation' => 1,
            'publicKey' => $this->base64UrlBytes($value['publicKey'] ?? null, 32, 'targetSigningKey.publicKey')];
        $signingKeyJson = json_encode($signingKey, JSON_THROW_ON_ERROR);
        $outcome = $this->transaction(function () use ($transferId,$device,$code,$publicKey,$deviceId,$deviceName,$confirmation,
            $signingKey,$signingKeyJson): string {
            $row = $this->currentOwnerTransfer($transferId, true);
            if (!$row || !$row['owner_public_key'] || !in_array($row['state'], ['pending','target-ready','owner-provisioned','target-wrapped'], true) ||
                $row['target_user_id'] !== $device['userId'] || $row['organization_id'] !== $device['organizationId'] ||
                !Security::safeHashEquals(Security::tokenHash($code),(string)$row['code_hash'])) {
                return 'unavailable';
            }
            $query = $this->pdo->prepare("SELECT k.*, v.signing_key_id AS revoked_signing_key_id
                    FROM device_signing_keys k JOIN vault_recipient_keys r ON r.device_id = k.device_id
                        AND r.user_id = k.user_id AND r.organization_id = k.organization_id
                        AND r.signing_key_id = k.signing_key_id AND r.signing_generation = k.key_generation
                    LEFT JOIN signing_key_revocations v ON v.user_id = k.user_id AND v.signing_key_id = k.signing_key_id
                    WHERE k.device_id = ? FOR UPDATE");
            $query->execute([$deviceId]);
            $registered = $query->fetch();
            if (!$registered || $registered['revoked_signing_key_id'] !== null ||
                $registered['signing_key_id'] !== $signingKey['keyId'] || (int)$registered['key_generation'] !== 1 ||
                $registered['public_key_base64url'] !== $signingKey['publicKey'] ||
                $this->confirmedRecipientSigningKey($device) !== $signingKey['publicKey']) {
                throw new ApiException(403, 'FORBIDDEN', 'A confirmed successor signing key is required');
            }
            $this->assertSigningKeyRow($registered, $device);
            if ($row['state'] !== 'pending') {
                if ($row['joined_by_device_id'] === $device['deviceId'] && $row['target_public_key'] === $publicKey &&
                    $row['target_device_id'] === $deviceId && $row['target_device_name'] === $deviceName &&
                    $row['recipient_confirmation'] === $confirmation && $row['target_signing_key_json'] === $signingKeyJson) return 'joined';
                $update = $this->pdo->prepare("UPDATE owner_transfers SET state='cancelled', encrypted_owner_bundle_json=NULL,
                    wrapped_management_key_json=NULL, rotation_candidate_json=NULL, sender_confirmation=NULL WHERE transfer_id=?");
                $update->execute([$transferId]);
                return 'cancelled';
            }
            $update = $this->pdo->prepare("UPDATE owner_transfers SET state='target-ready', target_public_key=?, target_ready_at=?,
                target_device_id=?, target_device_name=?, joined_by_device_id=?, recipient_confirmation=?, target_signing_key_json=? WHERE transfer_id=?");
            $update->execute([$publicKey,$this->now(),$deviceId,$deviceName,$device['deviceId'],$confirmation,$signingKeyJson,$transferId]);
            return 'joined';
        });
        if ($outcome === 'unavailable') throw new ApiException(404,'NOT_FOUND','Owner transfer is invalid or expired');
        if ($outcome === 'cancelled') throw new ApiException(409,'INVALID_REQUEST','Conflicting Owner transfer requests cancelled the transfer');
        $this->respond($this->serializeOwnerTransfer($this->currentOwnerTransfer($transferId, false)));
    }

    private function getTargetOwnerTransfer(string $transferId): void
    {
        $device = $this->authenticate(); $row = $this->currentOwnerTransfer($transferId, false);
        if (!$row || $device['scope'] !== 'full' || $row['target_user_id'] !== $device['userId'] ||
            $row['organization_id'] !== $device['organizationId']) throw new ApiException(404,'NOT_FOUND','Owner transfer not found');
        $this->respond($this->serializeOwnerTransfer($row));
    }

    private function getOwnerTransfer(string $transferId): void
    {
        $device = $this->ownerOnly(); $row = $this->currentOwnerTransfer($transferId, false);
        if (!$row || $row['organization_id'] !== $device['organizationId'] || $row['old_owner_user_id'] !== $device['userId']) {
            throw new ApiException(404,'NOT_FOUND','Owner transfer not found');
        }
        $this->respond($this->serializeOwnerTransfer($row));
    }

    private function getOwnerTransferRotation(string $transferId): void
    {
        $device = $this->authenticate();
        $this->pdo->exec('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
        $result = $this->transaction(function () use ($device, $transferId): array {
            $transfer = $this->currentOwnerTransfer($transferId, true);
            if (!$transfer || !in_array($transfer['state'], ['owner-provisioned', 'target-wrapped'], true) ||
                $transfer['organization_id'] !== $device['organizationId'] || $transfer['target_user_id'] !== $device['userId'] ||
                $transfer['joined_by_device_id'] !== $device['deviceId'] || $device['scope'] !== 'full' ||
                !$transfer['target_signing_key_json'] || !$transfer['encrypted_owner_bundle_json'] || !$transfer['sender_confirmation']) {
                throw new ApiException(404, 'NOT_FOUND', 'Owner transfer not found');
            }
            $active = $this->currentSigningDevice($device, $device['deviceId']);
            if ($active['status'] !== 'active') throw new ApiException(404, 'NOT_FOUND', 'Owner transfer not found');
            $formerOwner = $transfer['old_owner_user_id'];
            $organization = $this->pdo->prepare('SELECT encrypted_management_key_json FROM organizations
                WHERE organization_id = ? AND owner_user_id = ? FOR UPDATE');
            $organization->execute([$device['organizationId'], $formerOwner]);
            $management = $organization->fetchColumn();
            if ($management === false) throw new ApiException(409, 'REVISION_CONFLICT', 'Organization Owner changed');
            $managementWrap = Validator::unlockWrappedKey($this->decodeStoredJson($management), 'user', $formerOwner);
            $read = $this->pdo->prepare('SELECT space_id, kind, owner_user_id, revision, envelope_json FROM spaces
                WHERE organization_id = ? ORDER BY space_id FOR UPDATE');
            $read->execute([$device['organizationId']]);
            $binding = null;
            $spaces = [];
            foreach ($read->fetchAll() as $space) {
                $scope = array_replace($device, ['userId' => $space['owner_user_id'] ?? $device['userId']]);
                $recipients = $this->rotationRecipientDevices($scope, $space['space_id'], $space['kind'], true);
                $devices = array_values(array_filter($recipients, static fn(array $recipient): bool => $recipient['userId'] !== $formerOwner));
                if ($space['kind'] === 'personal' && $space['owner_user_id'] === $device['userId']) {
                    $binding = array_column($devices, 'recipientKey', 'deviceId')[$device['deviceId']] ?? null;
                }
                $spaces[] = ['spaceId' => $space['space_id'], 'kind' => $space['kind'], 'ownerUserId' => $space['owner_user_id'],
                    'revision' => (int)$space['revision'], 'envelope' => $this->decodeStoredJson($space['envelope_json']),
                    'devices' => $devices, 'excludedDeviceIds' => array_values(array_column(
                        array_filter($devices, static fn(array $recipient): bool => $recipient['recipientKey'] === null), 'deviceId'))];
            }
            $signingKey = $this->decodeStoredJson($transfer['target_signing_key_json']);
            if (!$binding || $binding['claim']['signingKeyId'] !== $signingKey['keyId'] ||
                $binding['claim']['signingGeneration'] !== $signingKey['generation'] || $binding['signingPublicKey'] !== $signingKey['publicKey']) {
                throw new ApiException(409, 'REVISION_CONFLICT', 'Successor signing key changed');
            }
            $registry = $this->pdo->prepare('SELECT revision, iv, ciphertext FROM use_only_trust_registries
                WHERE organization_id = ? FOR UPDATE');
            $registry->execute([$device['organizationId']]);
            $trust = $registry->fetch();
            if ($trust) $trust['revision'] = (int)$trust['revision'];
            return ['managementGeneration' => Validator::wrappedKeyGeneration($managementWrap),
                'spaces' => $spaces, 'trust' => $trust ?: null];
        });
        $this->respond($result);
    }

    private function provisionOwnerTransfer(string $transferId): void
    {
        $device = $this->ownerOnly();
        $body = $this->body();
        $this->onlyKeys($body, ['ownerPublicKey','encryptedOwnerBundle','recipientConfirmation','senderConfirmation']);
        $ownerPublicKey = $this->p256PublicKey($body['ownerPublicKey'] ?? null, 'ownerPublicKey');
        $recipientConfirmation = $this->base64UrlBytes($body['recipientConfirmation'] ?? null, 32, 'recipientConfirmation');
        $senderConfirmation = $this->base64UrlBytes($body['senderConfirmation'] ?? null, 32, 'senderConfirmation');
        $this->transaction(function () use ($transferId,$device,$body,$ownerPublicKey,$recipientConfirmation,$senderConfirmation): void {
            $row = $this->currentOwnerTransfer($transferId, true);
            if (!$row || !in_array($row['state'], ['target-ready','owner-provisioned','target-wrapped'], true) ||
                $row['organization_id'] !== $device['organizationId'] || $row['old_owner_user_id'] !== $device['userId'] ||
                $row['initiated_by_device_id'] !== $device['deviceId'] || $row['owner_public_key'] !== $ownerPublicKey ||
                $row['recipient_confirmation'] !== $recipientConfirmation) {
                throw new ApiException(404,'NOT_FOUND','Owner transfer not found');
            }
            $encrypted = $this->encryptedOwnerTransferJson($body['encryptedOwnerBundle'] ?? null,$ownerPublicKey,(string)$row['target_public_key']);
            if ($row['state'] !== 'target-ready') {
                if ($row['encrypted_owner_bundle_json'] === $encrypted && $row['sender_confirmation'] === $senderConfirmation) return;
                throw new ApiException(409,'INVALID_REQUEST','Owner transfer already has an encrypted bundle');
            }
            $update = $this->pdo->prepare("UPDATE owner_transfers SET state='owner-provisioned', encrypted_owner_bundle_json=?,
                sender_confirmation=?, owner_provisioned_at=? WHERE transfer_id=?");
            $update->execute([$encrypted,$senderConfirmation,$this->now(),$transferId]);
        });
        $this->respond($this->serializeOwnerTransfer($this->currentOwnerTransfer($transferId, false)));
    }

    private function putOwnerTransferRotation(string $transferId): void
    {
        $device = $this->authenticate();
        $body = $this->body();
        $this->onlyKeys($body, ['request', 'record', 'signature']);
        $rotation = Validator::object($body['request'] ?? null);
        $this->onlyKeys($rotation, ['spaces', 'management', 'trust']);
        $record = Validator::requiredString($body, 'record', $this->config->maxEnvelopeBytes * 3);
        $signature = $this->base64UrlBytes($body['signature'] ?? null, 64, 'signature');
        $bytes = Security::decodeBase64Url($record);
        if ($bytes === null || Security::base64Url($bytes) !== $record) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Rotation record is invalid');
        }
        try {
            $fields = json_decode($bytes, true, 64, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Rotation record is invalid');
        }
        $digest = $this->transaction(function () use ($transferId, $device, $record, $bytes, $signature, $fields, $rotation): string {
            $row = $this->currentOwnerTransfer($transferId, true);
            if (!$row || !in_array($row['state'], ['owner-provisioned', 'target-wrapped'], true) ||
                $row['organization_id'] !== $device['organizationId'] || $row['target_user_id'] !== $device['userId'] ||
                $row['joined_by_device_id'] !== $device['deviceId'] || $device['scope'] !== 'full' ||
                !$row['target_signing_key_json'] || !$row['encrypted_owner_bundle_json'] || !$row['sender_confirmation']) {
                throw new ApiException(404, 'NOT_FOUND', 'Owner transfer not found');
            }
            $active = $this->currentSigningDevice($device, $device['deviceId']);
            if ($active['status'] !== 'active') throw new ApiException(404, 'NOT_FOUND', 'Owner transfer not found');
            $signer = $this->decodeStoredJson($row['target_signing_key_json']);
            $query = $this->pdo->prepare("SELECT k.*, v.signing_key_id AS revoked_signing_key_id FROM device_signing_keys k
                JOIN vault_recipient_keys r ON r.device_id = k.device_id AND r.user_id = k.user_id
                    AND r.organization_id = k.organization_id AND r.signing_key_id = k.signing_key_id
                    AND r.signing_generation = k.key_generation
                LEFT JOIN signing_key_revocations v ON v.user_id = k.user_id AND v.signing_key_id = k.signing_key_id
                WHERE k.device_id = ? FOR UPDATE");
            $query->execute([$device['deviceId']]);
            $registered = $query->fetch();
            if (!$registered || $registered['revoked_signing_key_id'] !== null || $registered['signing_key_id'] !== $signer['keyId'] ||
                (int)$registered['key_generation'] !== $signer['generation'] ||
                $registered['public_key_base64url'] !== $signer['publicKey'] ||
                $this->confirmedRecipientSigningKey($device) !== $signer['publicKey'] ||
                !is_array($fields) || !array_is_list($fields) || count($fields) !== 7 ||
                $fields[0] !== 'key-vault/vault-rotation-record/v1' || $fields[1] !== $transferId ||
                $fields[2] !== $device['organizationId'] ||
                $fields[3] !== [$device['deviceId'], $signer['keyId'], $signer['generation']]) {
                throw new ApiException(403, 'FORBIDDEN', 'The verified successor key must sign the candidate');
            }
            $this->assertSigningKeyRow($registered, $device);
            VaultRotationProof::verifyBytes($bytes, $signature, $signer['publicKey']);
            $digest = Security::sha256Base64Url($bytes);
            $candidate = json_encode(['record' => $record, 'signature' => $signature, 'rotationDigest' => $digest, 'request' => $rotation],
                JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
            if ($row['rotation_candidate_json'] !== $candidate) {
                $update = $this->pdo->prepare("UPDATE owner_transfers SET state = 'target-wrapped', rotation_candidate_json = ?,
                    wrapped_management_key_json = NULL, target_wrapped_at = ? WHERE transfer_id = ?");
                $update->execute([$candidate, $this->now(), $transferId]);
            }
            return $digest;
        });
        $this->respond(['rotationDigest' => $digest]);
    }

    private function wrapOwnerTransfer(string $transferId): void
    {
        $device = $this->authenticate(); $row = $this->currentOwnerTransfer($transferId, false);
        if (!$row || $device['scope'] !== 'full' || !in_array($row['state'], ['owner-provisioned','target-wrapped'], true) ||
            $row['target_user_id'] !== $device['userId'] || $row['organization_id'] !== $device['organizationId'] ||
            $row['joined_by_device_id'] !== $device['deviceId'] || !$row['sender_confirmation']) {
            throw new ApiException(404,'NOT_FOUND','Owner transfer not found');
        }
        $body = $this->body(); $this->onlyKeys($body, ['wrappedManagementKey']);
        $wrapped = $this->wrappedKeyJson($body['wrappedManagementKey'] ?? null,'user',$device['userId']);
        if ($row['state'] === 'target-wrapped') {
            if ($row['wrapped_management_key_json'] !== $wrapped) throw new ApiException(409,'INVALID_REQUEST','Owner transfer already has a wrapped key');
            $this->respond($this->serializeOwnerTransfer($row));
            return;
        }
        $now = $this->now();
        $update = $this->pdo->prepare("UPDATE owner_transfers SET state='target-wrapped',wrapped_management_key_json=?,
            target_wrapped_at=? WHERE transfer_id=? AND state='owner-provisioned' AND expires_at>?");
        $update->execute([$wrapped,$now,$transferId,$now]);
        if ($update->rowCount() !== 1) throw new ApiException(409,'INVALID_REQUEST','Owner transfer state changed');
        $this->respond($this->serializeOwnerTransfer($this->currentOwnerTransfer($transferId, false)));
    }

    private function finalizeOwnerTransfer(string $transferId): void
    {
        $device = $this->ownerOnly(); $now = $this->now();
        $body = $this->body();
        $this->onlyKeys($body, ['rotationDigest', 'signature', 'history']);
        $this->pdo->exec('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
        $result = $this->transaction(function () use ($transferId, $device, $now, $body): array {
            $head = $this->database->lockRevocationHistoryHead($device['organizationId']);
            $device = $this->refreshRevocationActor($device);
            if ($device['role'] !== 'owner') throw new ApiException(403, 'FORBIDDEN', 'Owner access required');
            $row = $this->currentOwnerTransfer($transferId, true);
            if (!$row || $row['state'] !== 'target-wrapped' || $row['organization_id'] !== $device['organizationId'] ||
                $row['old_owner_user_id'] !== $device['userId'] || $row['initiated_by_device_id'] !== $device['deviceId'] ||
                !$row['sender_confirmation'] || !$row['target_signing_key_json']) {
                throw new ApiException(404,'NOT_FOUND','Owner transfer not found');
            }
            if (!isset($body['rotationDigest'], $body['signature'])) {
                throw new ApiException(409, 'REVISION_CONFLICT', 'A signed Owner transfer approval is required');
            }
            $digest = $this->base64UrlBytes($body['rotationDigest'], 32, 'rotationDigest');
            $signature = $this->base64UrlBytes($body['signature'], 64, 'signature');
            $candidate = $this->decodeStoredJson($row['rotation_candidate_json'] ?? '{}');
            if (($candidate['rotationDigest'] ?? null) !== $digest) {
                throw new ApiException(409, 'REVISION_CONFLICT', 'The approved rotation candidate changed');
            }
            $root = $this->activeOwnerSigningRoot();
            $root->execute([$device['organizationId'], $device['userId'], $device['deviceId']]);
            $previous = $root->fetch();
            if (!$previous) throw new ApiException(403, 'FORBIDDEN', 'A verified active Owner signing root is required');
            $targetKey = $this->decodeStoredJson($row['target_signing_key_json']);
            $successor = array_replace($device, ['userId' => $row['target_user_id'], 'deviceId' => $row['joined_by_device_id']]);
            if ($this->confirmedRecipientSigningKey($successor) !== $targetKey['publicKey'] ||
                $previous['public_key_base64url'] === $targetKey['publicKey']) {
                throw new ApiException(409, 'REVISION_CONFLICT', 'Successor signing key changed');
            }
            $reuse = $this->pdo->prepare("SELECT 1 FROM owner_transfers WHERE organization_id = ? AND (
                BINARY JSON_UNQUOTE(JSON_EXTRACT(rotation_approval_json, '$.from.publicKey')) = ? OR
                BINARY JSON_UNQUOTE(JSON_EXTRACT(rotation_approval_json, '$.to.publicKey')) = ?) FOR UPDATE");
            $reuse->execute([$device['organizationId'], $targetKey['publicKey'], $targetKey['publicKey']]);
            if ($reuse->fetchColumn()) {
                throw new ApiException(409, 'REVISION_CONFLICT', 'An earlier Owner signing key cannot be reused');
            }
            $approval = [
                'transferId' => $transferId, 'organizationId' => $device['organizationId'],
                'from' => ['organizationId' => $device['organizationId'], 'ownerUserId' => $device['userId'],
                    'deviceId' => $device['deviceId'], 'keyId' => $previous['signing_key_id'],
                    'generation' => (int)$previous['key_generation'], 'publicKey' => $previous['public_key_base64url']],
                'to' => ['organizationId' => $device['organizationId'], 'ownerUserId' => $successor['userId'],
                    'deviceId' => $successor['deviceId']] + $targetKey,
                'rotationDigest' => $digest, 'signature' => $signature,
            ];
            VaultRotationProof::verifyBytes(VaultRotationProof::approvalBytes($approval), $signature, $approval['from']['publicKey']);
            $targetQuery = $this->pdo->prepare('SELECT role,status FROM users WHERE user_id=? AND organization_id=? FOR UPDATE');
            $targetQuery->execute([$row['target_user_id'],$device['organizationId']]); $target = $targetQuery->fetch();
            if (!$target || $target['status'] !== 'active' || !in_array($target['role'],['member','manager'],true)) {
                throw new ApiException(409,'INVALID_REQUEST','Transfer target account changed');
            }
            if ($head !== null) {
                $devices = $this->pdo->prepare('SELECT device_id FROM devices WHERE user_id = ?
                    AND (revoked_at IS NULL OR self_recovery_allowed = 1) ORDER BY device_id FOR UPDATE');
                $devices->execute([$device['userId']]);
                $this->appendRevocationOperation($head, $device, $successor['userId'], 'owner-transfer',
                    $devices->fetchAll(PDO::FETCH_COLUMN), [$previous['signing_key_id']],
                    [$transferId, $digest, $successor['deviceId'], $targetKey['keyId'], $targetKey['publicKey']], $body);
            }
            $demote = $this->pdo->prepare("UPDATE users SET role='member' WHERE user_id=? AND role='owner'");
            $demote->execute([$device['userId']]); if ($demote->rowCount() !== 1) throw new ApiException(409,'INVALID_REQUEST','Organization Owner changed');
            $promote = $this->pdo->prepare("UPDATE users SET role='owner' WHERE user_id=? AND role IN('member','manager')");
            $promote->execute([$row['target_user_id']]); if ($promote->rowCount() !== 1) throw new ApiException(409,'INVALID_REQUEST','Transfer target account changed');
            $organization = $this->pdo->prepare('UPDATE organizations SET owner_user_id=?
                WHERE organization_id=? AND owner_user_id=?');
            $organization->execute([$row['target_user_id'],$device['organizationId'],$device['userId']]);
            if ($organization->rowCount() !== 1) throw new ApiException(409,'INVALID_REQUEST','Organization Owner changed');
            $full = $this->pdo->prepare("UPDATE devices SET revoked_at=? WHERE user_id=? AND scope='full' AND revoked_at IS NULL");
            $full->execute([$now,$device['userId']]); $fullCount = $full->rowCount();
            $mirror = $this->pdo->prepare("UPDATE devices SET revoked_at=? WHERE user_id=? AND scope='mirror-read' AND revoked_at IS NULL");
            $mirror->execute([$now,$device['userId']]); $mirrorCount = $mirror->rowCount();
            if ($fullCount + $mirrorCount > 0) {
                $state = $this->revocationState($device['userId']);
                $this->advanceRevocationState($device['userId'], $state, (int)$state['minimum_epoch'], $now);
            }
            $clearRecovery = $this->pdo->prepare('UPDATE devices SET self_recovery_allowed = 0 WHERE user_id = ?');
            $clearRecovery->execute([$device['userId']]);
            $replaceRoot = $this->pdo->prepare('UPDATE owner_signing_roots SET user_id = ?, device_id = ?,
                signing_key_id = ?, public_key_base64url = ?, key_generation = ? WHERE organization_id = ?');
            $replaceRoot->execute([$successor['userId'], $successor['deviceId'], $targetKey['keyId'],
                $targetKey['publicKey'], $targetKey['generation'], $device['organizationId']]);
            $rotation = Validator::object($candidate['request'] ?? null);
            $this->runOrganizationKeyRotation($successor, $rotation, [
                'operationId' => $transferId, 'requestHash' => $digest, 'signature' => $candidate['signature'],
            ], $device['userId']);
            $management = Validator::object($rotation['management']);
            $complete = $this->pdo->prepare("UPDATE owner_transfers SET state='completed',completed_at=?,
                rotation_candidate_json=NULL, encrypted_owner_bundle_json=NULL, rotation_approval_json=?, rotation_generation=?
                WHERE transfer_id=? AND state='target-wrapped' AND expires_at>?");
            $complete->execute([$now, json_encode($approval, JSON_THROW_ON_ERROR),
                $management['expectedGeneration'] + 1, $transferId, $now]);
            if ($complete->rowCount() !== 1) throw new ApiException(409,'INVALID_REQUEST','Owner transfer state changed');
            return ['revokedDeviceCount'=>$fullCount,'mirrorRevokedCount'=>$mirrorCount];
        });
        $this->respond(['transferId'=>$transferId,'state'=>'completed','oldOwnerRole'=>'member'] + $result);
    }

    private function createInvitation(): void
    {
        $device = $this->ownerOnly();
        $body = $this->body();
        $version = $this->staffProtocolVersion($body['protocolVersion'] ?? 1);
        $email = strtolower(Validator::requiredString($body, 'email', 320));
        if (!Validator::isEmail($email)) throw new ApiException(400, 'INVALID_REQUEST', 'email is invalid');
        $displayName = Validator::requiredString($body, 'displayName', 128);
        $role = $body['role'] ?? 'member';
        if ($role !== 'member' && $role !== 'manager') throw new ApiException(400, 'INVALID_REQUEST', 'role is invalid');
        $userId = Security::uuidV4();
        $invitationId = Security::uuidV4();
        $code = Security::secret();
        $now = $this->now();
        $expiresAt = $this->afterMinutes($version === 2 ? 15 : 24 * 60);
        try {
            $this->transaction(function () use ($device, $email, $displayName, $role,
                $invitationId, $code, $now, $expiresAt, $version, &$userId): void {
                $pending = false;
                if ($version === 2) {
                    $find = $this->pdo->prepare("SELECT user_id FROM users
                        WHERE organization_id=? AND email=? AND status='invited' FOR UPDATE");
                    $find->execute([$device['organizationId'], $email]);
                    $pending = $find->fetchColumn();
                }
                if ($pending !== false) {
                    $userId = (string)$pending;
                    $live = $this->pdo->prepare("SELECT 1 FROM invitations i LEFT JOIN staff_provisionings p ON p.invitation_id=i.invitation_id
                        WHERE i.user_id=? AND i.staff_protocol_version=2 AND i.expires_at>?
                        AND (p.state IS NULL OR p.state IN('key-ready','owner-provisioned','staff-wrapped'))");
                    $live->execute([$userId, $now]);
                    if ($live->fetchColumn()) throw new ApiException(409, 'INVALID_REQUEST', 'A staff invitation is already active');
                    $cancel = $this->pdo->prepare("UPDATE staff_provisionings SET state='cancelled',encrypted_owner_bundle_json=NULL,
                        recipient_confirmation=NULL,sender_confirmation=NULL,shared_envelope_json=NULL,personal_envelope_json=NULL
                        WHERE user_id=? AND state IN('key-ready','owner-provisioned','staff-wrapped')");
                    $cancel->execute([$userId]);
                    $expire = $this->pdo->prepare('UPDATE invitations SET expires_at=? WHERE user_id=? AND expires_at>?');
                    $expire->execute([$now, $userId, $now]);
                    $update = $this->pdo->prepare('UPDATE users SET display_name=?,role=? WHERE user_id=?');
                    $update->execute([$displayName, $role, $userId]);
                } else {
                    $user = $this->pdo->prepare("INSERT INTO users
                        (user_id, organization_id, email, display_name, role, status, created_at)
                        VALUES (?, ?, ?, ?, ?, 'invited', ?)");
                    $user->execute([$userId, $device['organizationId'], $email, $displayName, $role, $now]);
                    $stateHash = $this->revocationStateRowHash($device['organizationId'], $userId, 0, 0, $now);
                    $state = $this->pdo->prepare('INSERT INTO user_revocation_state
                        (organization_id, user_id, revision, minimum_epoch, updated_at, row_sha256)
                        VALUES (?, ?, 0, 0, ?, ?)');
                    $state->execute([$device['organizationId'], $userId, $now, $stateHash]);
                }
                $invitation = $this->pdo->prepare('INSERT INTO invitations
                    (invitation_id, organization_id, user_id, code_hash, expires_at, created_at, staff_protocol_version)
                    VALUES (?, ?, ?, ?, ?, ?, ?)');
                $invitation->execute([$invitationId, $device['organizationId'], $userId,
                    Security::tokenHash($code), $expiresAt, $now, $version]);
            });
        } catch (PDOException $error) {
            if ($this->isConstraintViolation($error)) {
                throw new ApiException(400, 'INVALID_REQUEST', 'A user with that email already exists');
            }
            throw $error;
        }
        $this->respond(['id' => $invitationId, 'userId' => $userId, 'code' => $code, 'expiresAt' => $expiresAt,
            'protocolVersion' => $version], 201);
    }

    private function getPersonalSpace(string $userId): void
    {
        $device = $this->ownerOnly();
        $statement = $this->pdo->prepare("SELECT s.* FROM spaces s JOIN users u ON u.user_id = s.owner_user_id
            WHERE s.kind = 'personal' AND s.owner_user_id = ? AND u.organization_id = ?");
        $statement->execute([$userId, $device['organizationId']]);
        $row = $statement->fetch();
        if (!$row) throw new ApiException(404, 'NOT_FOUND', 'Personal space not found');
        $this->respond($this->serializeSpace($row, true));
    }

    /** @param array{deviceId:string,userId:string,organizationId:string,role:string,scope:string,status:string} $device @return array<string,mixed> */
    private function accessibleSpace(string $spaceId, array $device, bool $write, bool $forUpdate = false): array
    {
        $sql = 'SELECT s.*, sm.permission FROM spaces s LEFT JOIN space_members sm
            ON sm.space_id = s.space_id AND sm.user_id = ? WHERE s.space_id = ?' . ($forUpdate ? ' FOR UPDATE' : '');
        $statement = $this->pdo->prepare($sql);
        $statement->execute([$device['userId'], $spaceId]);
        $row = $statement->fetch();
        $allowed = $row && $row['organization_id'] === $device['organizationId'] &&
            ($device['role'] === 'owner' ||
             ($row['kind'] === 'personal' && $row['owner_user_id'] === $device['userId']) ||
             ($row['kind'] === 'shared' && $row['permission'] !== null && (!$write || $row['permission'] === 'write')));
        if (!$allowed) throw new ApiException(404, 'NOT_FOUND', 'Space not found');
        return $row;
    }

    /** @return array<string,mixed> */
    private function rawSpace(string $spaceId): array
    {
        $statement = $this->pdo->prepare('SELECT * FROM spaces WHERE space_id = ?');
        $statement->execute([$spaceId]);
        $row = $statement->fetch();
        if (!$row) throw new ApiException(404, 'NOT_FOUND', 'Space not found');
        return $row;
    }

    private function assertActiveOrganizationUser(string $userId, string $organizationId, string $message): void
    {
        $statement = $this->pdo->prepare("SELECT organization_id FROM users WHERE user_id = ? AND status != 'suspended'");
        $statement->execute([$userId]);
        $row = $statement->fetch();
        if (!$row || $row['organization_id'] !== $organizationId) throw new ApiException(404, 'NOT_FOUND', $message);
    }

    /** @param array<string,mixed> $row @return array<string,mixed> */
    private function serializeSpace(array $row, bool $includeEnvelope): array
    {
        $result = [
            'id' => $row['space_id'], 'organizationId' => $row['organization_id'], 'kind' => $row['kind'],
            'ownerUserId' => $row['owner_user_id'], 'revision' => (int)$row['revision'],
            'payloadHash' => $row['payload_hash'], 'createdAt' => $row['created_at'], 'updatedAt' => $row['updated_at'],
        ];
        if ($includeEnvelope) {
            $json = (string)$row['envelope_json'];
            if (!hash_equals((string)$row['envelope_hash'], Security::sha256Base64Url($json))) {
                throw new ApiException(500, 'INVALID_REQUEST', 'Stored encrypted envelope failed integrity verification');
            }
            $result['envelope'] = $this->decodeStoredJson($json);
        }
        return $result;
    }

    private function putDeviceFillKey(string $targetId): void
    {
        $device = $this->authenticate();
        if ($device['scope'] !== 'full') throw new ApiException(403, 'FORBIDDEN', 'Full device scope is required');
        if ($targetId !== $device['deviceId']) throw new ApiException(404, 'NOT_FOUND', 'Device not found');
        $parsed = Validator::deviceFillKey($this->body());
        $now = $this->now();
        $this->transaction(function () use ($device, $targetId, $parsed, $now): void {
            $currentQuery = $this->pdo->prepare('SELECT * FROM device_fill_keys WHERE device_id = ? FOR UPDATE');
            $currentQuery->execute([$targetId]);
            $current = $currentQuery->fetch() ?: null;
            if ($current && $current['operation_id'] === $parsed['operation_id']) {
                if ($current['device_fill_key_id'] !== $parsed['device_fill_key_id'] ||
                    (int)$current['key_generation'] !== $parsed['key_generation'] ||
                    $current['public_key_base64url'] !== $parsed['public_key_base64url'] ||
                    ($parsed['signature'] !== null && $current['signature'] !== $parsed['signature'])) {
                    throw new ApiException(409, 'REVISION_CONFLICT', 'Fill-key operation is already bound');
                }
                return;
            }
            if ($current && $current['revoked_at'] === null && $parsed['signature'] !== null &&
                $current['device_fill_key_id'] === $parsed['device_fill_key_id'] &&
                (int)$current['key_generation'] === $parsed['key_generation'] &&
                $current['public_key_base64url'] === $parsed['public_key_base64url']) {
                if ($current['signature'] === $parsed['signature']) return;
                if ($current['signature'] === null) {
                    $proof = $this->pdo->prepare('UPDATE device_fill_keys SET signature = ?, updated_at = ? WHERE device_id = ?');
                    $proof->execute([$parsed['signature'], $now, $targetId]);
                    return;
                }
            }
            if ($current && $parsed['key_generation'] !== (int)$current['key_generation'] + 1) {
                throw new ApiException(409, 'REVISION_CONFLICT', 'Fill-key rotation is not monotonic');
            }
            if (!$current && $parsed['key_generation'] !== 1) {
                throw new ApiException(409, 'REVISION_CONFLICT', 'Initial fill-key generation must be 1');
            }
            if ($current) {
                $write = $this->pdo->prepare("UPDATE device_fill_keys SET device_fill_key_id = ?, key_generation = ?,
                    algorithm = 'ECDH-P256', public_key_base64url = ?, operation_id = ?, updated_at = ?, signature = ?, revoked_at = NULL
                    WHERE device_id = ?");
                $write->execute([$parsed['device_fill_key_id'], $parsed['key_generation'],
                    $parsed['public_key_base64url'], $parsed['operation_id'], $now, $parsed['signature'], $targetId]);
            } else {
                $write = $this->pdo->prepare("INSERT INTO device_fill_keys
                    (device_id, user_id, organization_id, device_fill_key_id, key_generation, algorithm,
                    public_key_base64url, operation_id, created_at, updated_at, signature, revoked_at)
                    VALUES (?, ?, ?, ?, ?, 'ECDH-P256', ?, ?, ?, ?, ?, NULL)");
                $write->execute([$targetId, $device['userId'], $device['organizationId'],
                    $parsed['device_fill_key_id'], $parsed['key_generation'], $parsed['public_key_base64url'],
                    $parsed['operation_id'], $now, $now, $parsed['signature']]);
            }
            if ($write->rowCount() !== 1) throw new ApiException(409, 'REVISION_CONFLICT', 'Fill key changed');
        });
        $this->respond(['device_id' => $targetId, 'device_fill_key_id' => $parsed['device_fill_key_id'],
            'key_generation' => $parsed['key_generation'], 'algorithm' => 'ECDH-P256']);
    }

    private function getDeviceFillKey(): void
    {
        $device = $this->authenticate();
        if ($device['scope'] !== 'full') throw new ApiException(403, 'FORBIDDEN', 'Full device scope is required');
        $query = $this->pdo->prepare('SELECT device_fill_key_id, key_generation, algorithm, revoked_at, signature
            FROM device_fill_keys WHERE device_id = ?');
        $query->execute([$device['deviceId']]);
        $row = $query->fetch();
        if (!$row || $row['revoked_at'] !== null) {
            throw new ApiException(404, 'DEVICE_NOT_REGISTERED', 'Fill key is not registered');
        }
        $this->respond([
            'device_id' => $device['deviceId'],
            'device_fill_key_id' => $row['device_fill_key_id'],
            'key_generation' => (int)$row['key_generation'],
            'algorithm' => $row['algorithm'],
            ...($row['signature'] === null ? [] : ['signature' => $row['signature']]),
        ]);
    }

    private function listRecipientFillKeys(): void
    {
        $device = $this->authenticate();
        if ($device['scope'] !== 'full') throw new ApiException(403, 'FORBIDDEN', 'Full device scope is required');
        $query = $this->queryParameters();
        $this->onlyKeys($query, ['user_id']);
        $userId = Validator::uuid($query['user_id'] ?? null, 'user_id');
        $this->assertActiveOrganizationUser($userId, $device['organizationId'], 'Recipient not found');
        $keys = $this->activeFillKeysForUser($userId);
        $this->respond(['user_id' => $userId, 'fill_keys' => $keys]);
    }

    private function getUseOnlyEnrollmentDevice(): void
    {
        $owner = $this->authenticate();
        if ($owner['scope'] !== 'full' || $owner['role'] !== 'owner') {
            throw new ApiException(403, 'FORBIDDEN', 'Owner device is required');
        }
        $query = $this->queryParameters();
        $this->onlyKeys($query, ['user_id', 'device_id']);
        $userId = Validator::uuid($query['user_id'] ?? null, 'user_id');
        $deviceId = Validator::uuid($query['device_id'] ?? null, 'device_id');
        $read = $this->pdo->prepare("SELECT d.name, u.display_name FROM devices d JOIN users u ON u.user_id = d.user_id
            WHERE d.device_id = ? AND u.user_id = ? AND u.organization_id = ? AND u.status = 'active'
                AND u.role IN ('manager', 'member') AND d.revoked_at IS NULL AND d.scope = 'full'");
        $read->execute([$deviceId, $userId, $owner['organizationId']]);
        $row = $read->fetch();
        if (!$row) throw new ApiException(404, 'NOT_FOUND', 'Recipient device not found');
        $this->respond(['deviceName' => $row['name'], 'userName' => $row['display_name']]);
    }

    private function listUseOnlyDeviceCertificates(): void
    {
        $owner = $this->authenticate();
        if ($owner['scope'] !== 'full' || $owner['role'] !== 'owner') {
            throw new ApiException(403, 'FORBIDDEN', 'Owner device is required');
        }
        $query = $this->queryParameters();
        $this->onlyKeys($query, ['user_id']);
        $userId = Validator::uuid($query['user_id'] ?? null, 'user_id');
        $this->assertActiveOrganizationUser($userId, $owner['organizationId'], 'Recipient not found');
        $read = $this->pdo->prepare("SELECT p.pairing_id, p.initiated_by_device_id, p.new_device_id,
                p.new_device_signing_public_key, p.device_certificate_json
            FROM device_pairings p
            JOIN devices issuer ON issuer.device_id = p.initiated_by_device_id AND issuer.user_id = p.user_id
            JOIN devices recipient ON recipient.device_id = p.new_device_id AND recipient.user_id = p.user_id
            WHERE p.organization_id = ? AND p.user_id = ? AND p.pairing_mode = 'new-device'
                AND p.state = 'completed' AND p.completed_at IS NOT NULL
                AND issuer.scope = 'full' AND recipient.scope = 'full'
                AND p.new_device_signing_public_key IS NOT NULL AND p.device_certificate_json IS NOT NULL
            ORDER BY p.completed_at, p.pairing_id LIMIT 512");
        $read->execute([$owner['organizationId'], $userId]);
        $certificates = [];
        foreach ($read as $row) {
            $proof = json_decode($row['device_certificate_json'], true);
            if (!is_int($proof['issuerSigningGeneration'] ?? null) || !is_string($proof['signature'] ?? null)) continue;
            $certificates[] = [
                'organizationId' => $owner['organizationId'], 'userId' => $userId,
                'deviceId' => $row['new_device_id'], 'signingGeneration' => 1,
                'signingPublicKey' => $row['new_device_signing_public_key'], 'transferId' => $row['pairing_id'],
                'issuerDeviceId' => $row['initiated_by_device_id'],
                'issuerSigningGeneration' => $proof['issuerSigningGeneration'], 'signature' => $proof['signature'],
            ];
        }
        $revoked = $this->pdo->prepare("SELECT device_id FROM devices
            WHERE user_id = ? AND scope = 'full' AND revoked_at IS NOT NULL ORDER BY device_id LIMIT 512");
        $revoked->execute([$userId]);
        $this->respond(['certificates' => $certificates, 'revokedDeviceIds' => $revoked->fetchAll(PDO::FETCH_COLUMN)]);
    }

    private function getUseOnlyTrustRegistry(): void
    {
        $owner = $this->authenticate();
        if ($owner['scope'] !== 'full' || $owner['role'] !== 'owner') {
            throw new ApiException(403, 'FORBIDDEN', 'Owner device is required');
        }
        $read = $this->pdo->prepare('SELECT r.revision, r.iv, r.ciphertext FROM organizations o
            LEFT JOIN use_only_trust_registries r ON r.organization_id = o.organization_id
            WHERE o.organization_id = ? AND o.owner_user_id = ?');
        $read->execute([$owner['organizationId'], $owner['userId']]);
        $row = $read->fetch();
        if (!$row) throw new ApiException(403, 'FORBIDDEN', 'Owner device is required');
        $this->respond(['registry' => $row['revision'] === null ? null : [
            'revision' => (int)$row['revision'], 'iv' => $row['iv'], 'ciphertext' => $row['ciphertext'],
        ]]);
    }

    private function putUseOnlyTrustRegistry(): void
    {
        $owner = $this->authenticate();
        if ($owner['scope'] !== 'full' || $owner['role'] !== 'owner') {
            throw new ApiException(403, 'FORBIDDEN', 'Owner device is required');
        }
        $expected = $this->requiredIfMatchRevision('trust registry revision');
        $body = $this->body();
        $this->onlyKeys($body, ['revision', 'iv', 'ciphertext']);
        $revision = $this->unsignedSafeIntegerValue($body['revision'] ?? null, 'revision', 1);
        $iv = $this->base64UrlBytes($body['iv'] ?? null, 12, 'iv');
        $ciphertext = Validator::requiredString($body, 'ciphertext', 1_000_000);
        if ($revision - 1 !== $expected || strlen($ciphertext) < 22 || Security::decodeBase64Url($ciphertext) === null) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Trust registry envelope is invalid');
        }
        $this->transaction(function () use ($owner, $expected, $revision, $iv, $ciphertext): void {
            $organization = $this->pdo->prepare('SELECT owner_user_id FROM organizations WHERE organization_id = ? FOR UPDATE');
            $organization->execute([$owner['organizationId']]);
            if ($organization->fetchColumn() !== $owner['userId']) {
                throw new ApiException(403, 'FORBIDDEN', 'Owner device is required');
            }
            $read = $this->pdo->prepare('SELECT revision, iv, ciphertext FROM use_only_trust_registries WHERE organization_id = ?');
            $read->execute([$owner['organizationId']]);
            $row = $read->fetch();
            $current = $row ? (int)$row['revision'] : 0;
            if ($current === $revision && $row['iv'] === $iv && hash_equals((string)$row['ciphertext'], $ciphertext)) return;
            if ($current !== $expected) {
                throw new ApiException(409, 'REVISION_CONFLICT', 'Trust registry revision changed', $current);
            }
            $this->saveUseOnlyTrustRegistry($owner['organizationId'], $revision, $iv, $ciphertext);
        });
        $this->respond(null, 204);
    }

    private function saveUseOnlyTrustRegistry(string $organizationId, int $revision, string $iv, string $ciphertext): void
    {
        $save = $this->pdo->prepare('INSERT INTO use_only_trust_registries (organization_id, revision, iv, ciphertext)
            VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE revision = VALUES(revision), iv = VALUES(iv),
            ciphertext = VALUES(ciphertext)');
        $save->execute([$organizationId, $revision, $iv, $ciphertext]);
    }

    private function createUseOnlyShare(): void
    {
        $device = $this->authenticate();
        if ($device['scope'] !== 'full') throw new ApiException(403, 'FORBIDDEN', 'Full device scope is required');
        $body = $this->body();
        Validator::assertNoSecretMaterial($body);
        $this->onlyKeys($body, ['share', 'catalog', 'capsules', 'catalog_envelopes']);
        $share = Validator::useOnlyShare(Validator::object($body['share'] ?? null));
        if ($share['owner_user_id'] !== $device['userId'] || $share['revoked_at'] !== null || $share['revision'] !== 1) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Share owner, revision, or revoked_at is invalid');
        }
        if ($share['owner_user_id'] === $share['recipient_user_id']) {
            throw new ApiException(400, 'INVALID_REQUEST', 'recipient cannot be the owner');
        }
        $catalogIn = $body['catalog'] ?? null;
        $capsulesIn = $body['capsules'] ?? null;
        if (!is_array($catalogIn) || $catalogIn === [] || !is_array($capsulesIn) || $capsulesIn === []) {
            throw new ApiException(400, 'INVALID_REQUEST', 'catalog and capsules are required');
        }
        $catalog = [];
        $seenRefs = [];
        foreach ($catalogIn as $item) {
            $entry = Validator::sealedUseOnlyCatalogEntry(Validator::object($item));
            if ($entry['share_id'] !== $share['share_id'] || $entry['revision'] !== 1 || $entry['usable'] !== true) {
                throw new ApiException(400, 'INVALID_REQUEST', 'catalog share identity is invalid');
            }
            if ($entry['entry_ref'] === $share['scope_root_id'] || isset($seenRefs[$entry['entry_ref']])) {
                throw new ApiException(400, 'INVALID_REQUEST', 'entry_ref must be opaque and unique');
            }
            $seenRefs[$entry['entry_ref']] = true;
            $catalog[] = $entry;
        }
        if ($share['scope_kind'] === 'entry' && count($catalog) !== 1) {
            throw new ApiException(400, 'INVALID_REQUEST', 'entry scope requires one catalog entry');
        }
        $capsules = [];
        foreach ($capsulesIn as $item) $capsules[] = Validator::useOnlyCapsule(Validator::object($item));
        $envelopes = $this->parseCatalogEnvelopes($body['catalog_envelopes'] ?? null);
        try {
            $result = $this->transaction(function () use ($device, $share, $catalog, $capsules, $envelopes): array {
                $this->assertActiveOrganizationUser($share['recipient_user_id'], $device['organizationId'], 'Recipient not found');
                $fillKeys = $this->selectedActiveFillKeys($share['recipient_user_id'], $capsules);
                $this->matchCatalogEnvelopes($envelopes, $capsules, $fillKeys, 1);
                $required = [];
                foreach ($catalog as $entry) {
                    foreach ($fillKeys as $fill) {
                        $required[$entry['entry_ref'] . ':' . $fill['device_id']] = $fill;
                    }
                }
                foreach ($capsules as $capsule) {
                    if ($capsule['share_id'] !== $share['share_id'] || $capsule['capsule_revision'] !== 1) {
                        throw new ApiException(400, 'INVALID_REQUEST', 'capsule share identity is invalid');
                    }
                    $key = $capsule['entry_ref'] . ':' . $capsule['recipient_device_id'];
                    if (!isset($required[$key])) {
                        throw new ApiException(400, 'INVALID_REQUEST', 'capsule device is not an active fill device');
                    }
                    if ($required[$key]['device_fill_key_id'] !== $capsule['device_fill_key_id']) {
                        throw new ApiException(400, 'INVALID_REQUEST', 'capsule fill key does not match the registered key');
                    }
                    unset($required[$key]);
                }
                if ($required !== []) {
                    throw new ApiException(400, 'INVALID_REQUEST', 'capsule required for every selected recipient device');
                }
                $insertShare = $this->pdo->prepare('INSERT INTO use_only_shares
                    (share_id, organization_id, owner_user_id, recipient_user_id, scope_kind, scope_root_id,
                    access_mode, schema_version, created_at, revoked_at, revision, created_by_device_id)
                    VALUES (?, ?, ?, ?, ?, ?, \'use_only\', 2, ?, NULL, 1, ?)');
                $insertShare->execute([$share['share_id'], $device['organizationId'], $share['owner_user_id'],
                    $share['recipient_user_id'], $share['scope_kind'], $share['scope_root_id'],
                    $share['created_at'], $device['deviceId']]);
                $insertCatalog = $this->pdo->prepare('INSERT INTO use_only_catalog_entries
                    (share_id, entry_ref, schema_version, access_mode, usable, revision)
                    VALUES (?, ?, 2, \'use_only\', 1, 1)');
                foreach ($catalog as $entry) {
                    $insertCatalog->execute([$share['share_id'], $entry['entry_ref']]);
                }
                $insertCapsule = $this->pdo->prepare('INSERT INTO use_only_credential_capsules
                    (share_id, entry_ref, recipient_device_id, device_fill_key_id, schema_version, capsule_revision,
                    algorithm, sender_public_key, salt, nonce, ciphertext, ciphertext_sha256, catalog_envelope_json)
                    VALUES (?, ?, ?, ?, 1, 1, ?, ?, ?, ?, ?, ?, ?)');
                foreach ($capsules as $capsule) {
                    $insertCapsule->execute([$share['share_id'], $capsule['entry_ref'], $capsule['recipient_device_id'],
                        $capsule['device_fill_key_id'], $capsule['algorithm'], $capsule['sender_public_key'],
                        $capsule['salt'], $capsule['nonce'], $capsule['ciphertext'], $capsule['ciphertext_sha256'],
                        json_encode($envelopes[$this->catalogEnvelopeIndex($capsule)], JSON_THROW_ON_ERROR)]);
                }
                return ['share' => $share, 'catalog' => $catalog];
            });
        } catch (PDOException $error) {
            if ($this->isConstraintViolation($error)) {
                throw new ApiException(409, 'REVISION_CONFLICT', 'Share already exists');
            }
            throw $error;
        }
        $this->respond($result);
    }

    private function catalogEnvelopeIndex(array $envelope): string
    {
        return $envelope['entry_ref'] . ':' . $envelope['recipient_device_id'];
    }

    private function parseCatalogEnvelopes(mixed $input): array
    {
        if (!is_array($input) || !array_is_list($input)) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Catalog envelopes are required');
        }
        $envelopes = [];
        foreach ($input as $item) {
            $envelope = Validator::useOnlyCatalogEnvelope(Validator::object($item));
            $index = $this->catalogEnvelopeIndex($envelope);
            if (isset($envelopes[$index])) throw new ApiException(400, 'INVALID_REQUEST', 'Duplicate catalog envelope');
            $envelopes[$index] = $envelope;
        }
        return $envelopes;
    }

    private function matchCatalogEnvelopes(array $envelopes, array $capsules, array $keys, int $revision): void
    {
        foreach ($capsules as $capsule) {
            $index = $this->catalogEnvelopeIndex($capsule);
            $envelope = $envelopes[$index] ?? null;
            if ($envelope === null || $capsule['capsule_revision'] !== $revision ||
                $envelope['catalog_revision'] !== $revision || $envelope['share_id'] !== $capsule['share_id'] ||
                $envelope['device_fill_key_id'] !== $capsule['device_fill_key_id'] ||
                $envelope['key_generation'] !== $keys[$capsule['recipient_device_id']]['key_generation']) {
                throw new ApiException(400, 'INVALID_REQUEST', 'Catalog envelope does not match the credential capsule');
            }
            unset($envelopes[$index]);
        }
        if ($envelopes !== []) throw new ApiException(400, 'INVALID_REQUEST', 'Unexpected catalog envelope');
    }

    private function listUseOnlyShares(): void
    {
        $device = $this->authenticate();
        if ($device['scope'] !== 'full') throw new ApiException(403, 'FORBIDDEN', 'Full device scope is required');
        $owned = $this->pdo->prepare('SELECT * FROM use_only_shares WHERE owner_user_id = ? ORDER BY created_at');
        $owned->execute([$device['userId']]);
        $received = $this->pdo->prepare('SELECT s.*, c.entry_ref,
            c.schema_version AS catalog_schema_version, c.usable, c.revision AS catalog_revision,
            k.key_generation AS current_fill_key_generation, p.catalog_envelope_json
            FROM use_only_shares s
            JOIN use_only_catalog_entries c ON c.share_id = s.share_id
            LEFT JOIN device_fill_keys k ON k.device_id = ? AND k.user_id = s.recipient_user_id AND k.revoked_at IS NULL
            LEFT JOIN use_only_credential_capsules p ON p.share_id = c.share_id AND p.entry_ref = c.entry_ref
                AND p.recipient_device_id = k.device_id AND p.device_fill_key_id = k.device_fill_key_id
                AND p.capsule_revision = c.revision
            WHERE s.recipient_user_id = ? ORDER BY s.created_at');
        $received->execute([$device['deviceId'], $device['userId']]);
        $this->respond([
            'owned' => array_map(fn(array $row): array => $this->serializeUseOnlyShare($row), $owned->fetchAll()),
            'received' => array_map(function (array $row): array {
                $catalog = $this->serializeUseOnlyCatalogEntry($row, $row['revoked_at'] === null,
                    (int)$row['catalog_schema_version'], (int)$row['catalog_revision']);
                $envelope = $catalog['schema_version'] === 2 && $catalog['usable'] && $row['catalog_envelope_json'] !== null
                    ? json_decode((string)$row['catalog_envelope_json'], true, 16, JSON_THROW_ON_ERROR) : null;
                if ($envelope !== null && $envelope['key_generation'] !== (int)$row['current_fill_key_generation']) {
                    $envelope = null;
                }
                return [
                    'share' => $this->serializeUseOnlyShare($row),
                    'catalog' => $catalog,
                    ...($envelope === null ? [] : ['catalog_envelope' => $envelope]),
                ];
            }, $received->fetchAll()),
        ]);
    }

    private function getUseOnlyShare(string $shareId): void
    {
        $device = $this->authenticate();
        if ($device['scope'] !== 'full') throw new ApiException(403, 'FORBIDDEN', 'Full device scope is required');
        $row = $this->loadUseOnlyShare($shareId);
        if ($row['owner_user_id'] !== $device['userId'] && $row['recipient_user_id'] !== $device['userId']) {
            throw new ApiException(404, 'NOT_FOUND', 'Share not found');
        }
        $catalog = $this->loadUseOnlyCatalog($shareId, $row['revoked_at'] === null);
        $this->respond(['share' => $this->serializeUseOnlyShare($row), 'catalog' => $catalog]);
    }

    private function migrateUseOnlyCatalog(string $shareId): void
    {
        $device = $this->authenticate();
        if ($device['scope'] !== 'full') throw new ApiException(403, 'FORBIDDEN', 'Full device scope is required');
        $body = $this->body();
        $this->onlyKeys($body, ['revision', 'catalog_envelopes']);
        $revision = $body['revision'] ?? null;
        if (!is_int($revision) || $revision < 1) throw new ApiException(400, 'INVALID_REQUEST', 'Invalid catalog revision');
        $envelopes = $this->parseCatalogEnvelopes($body['catalog_envelopes'] ?? null);
        $this->transaction(function () use ($device, $shareId, $revision, $envelopes): void {
            $query = $this->pdo->prepare('SELECT * FROM use_only_shares WHERE share_id = ? FOR UPDATE');
            $query->execute([$shareId]);
            $share = $query->fetch();
            if (!$share || $share['owner_user_id'] !== $device['userId'] || $share['revoked_at'] !== null) {
                throw new ApiException(404, 'NOT_FOUND', 'Share not found');
            }
            if ((int)$share['revision'] !== $revision) throw new ApiException(409, 'REVISION_CONFLICT', 'Share changed');
            $catalog = $this->loadUseOnlyCatalog($shareId, true);
            $legacy = array_filter($catalog, fn(array $entry): bool => $entry['schema_version'] === 1);
            if ($legacy === []) return;
            $keys = array_column($this->activeFillKeysForUser($share['recipient_user_id']), null, 'device_id');
            $capsuleQuery = $this->pdo->prepare('SELECT p.share_id, p.entry_ref, p.recipient_device_id, p.device_fill_key_id, p.capsule_revision
                FROM use_only_credential_capsules p
                JOIN use_only_catalog_entries c ON c.share_id = p.share_id AND c.entry_ref = p.entry_ref AND c.usable = 1
                WHERE p.share_id = ? AND p.capsule_revision = ?');
            $capsuleQuery->execute([$shareId, $revision]);
            $ready = [];
            foreach ($capsuleQuery->fetchAll() as $capsule) {
                $key = $keys[$capsule['recipient_device_id']] ?? null;
                if ($key !== null && $key['device_fill_key_id'] === $capsule['device_fill_key_id']) {
                    $capsule['capsule_revision'] = (int)$capsule['capsule_revision'];
                    $ready[$this->catalogEnvelopeIndex($capsule)] = $capsule;
                }
            }
            if ($ready === [] || array_diff_key($ready, $envelopes) !== []) {
                throw new ApiException(409, 'CAPSULE_NOT_READY', 'Current recipient capsules must be covered before migration');
            }
            $covered = array_intersect_key($envelopes, $ready);
            $this->matchCatalogEnvelopes($covered, $ready, $keys, $revision);
            $update = $this->pdo->prepare('UPDATE use_only_credential_capsules SET catalog_envelope_json = ?
                WHERE share_id = ? AND entry_ref = ? AND recipient_device_id = ?');
            foreach ($covered as $envelope) {
                $update->execute([json_encode($envelope, JSON_THROW_ON_ERROR), $shareId, $envelope['entry_ref'],
                    $envelope['recipient_device_id']]);
            }
            $this->pdo->prepare('UPDATE use_only_catalog_entries SET schema_version = 2 WHERE share_id = ?')->execute([$shareId]);
        });
        $this->respond(['updated' => true]);
    }

    private function revokeUseOnlyShare(string $shareId): void
    {
        $device = $this->authenticate();
        if ($device['scope'] !== 'full') throw new ApiException(403, 'FORBIDDEN', 'Full device scope is required');
        $now = $this->now();
        $result = $this->transaction(function () use ($device, $shareId, $now): array {
            $query = $this->pdo->prepare('SELECT * FROM use_only_shares WHERE share_id = ? FOR UPDATE');
            $query->execute([$shareId]);
            $row = $query->fetch();
            if (!$row || $row['owner_user_id'] !== $device['userId']) {
                throw new ApiException(404, 'NOT_FOUND', 'Share not found');
            }
            if ($row['revoked_at'] !== null) return $this->serializeUseOnlyShare($row);
            $next = (int)$row['revision'] + 1;
            $update = $this->pdo->prepare('UPDATE use_only_shares SET revoked_at = ?, revision = ? WHERE share_id = ? AND revoked_at IS NULL');
            $update->execute([$now, $next, $shareId]);
            if ($update->rowCount() !== 1) throw new ApiException(409, 'REVISION_CONFLICT', 'Share changed');
            $this->pdo->prepare('UPDATE use_only_catalog_entries SET usable = 0, revision = ? WHERE share_id = ?')
                ->execute([$next, $shareId]);
            $row['revoked_at'] = $now;
            $row['revision'] = $next;
            return $this->serializeUseOnlyShare($row);
        });
        $this->respond(['share' => $result]);
    }

    private function putUseOnlyCapsules(string $shareId): void
    {
        $device = $this->authenticate();
        if ($device['scope'] !== 'full') throw new ApiException(403, 'FORBIDDEN', 'Full device scope is required');
        $body = $this->body();
        Validator::assertNoSecretMaterial($body);
        $this->onlyKeys($body, ['capsules', 'catalog', 'catalog_envelopes']);
        $envelopes = array_key_exists('catalog_envelopes', $body) ? $this->parseCatalogEnvelopes($body['catalog_envelopes']) : null;
        $capsulesIn = $body['capsules'] ?? null;
        if (!is_array($capsulesIn)) {
            throw new ApiException(400, 'INVALID_REQUEST', 'capsules are required');
        }
        $capsules = [];
        foreach ($capsulesIn as $item) $capsules[] = Validator::useOnlyCapsule(Validator::object($item));
        $catalogIn = $body['catalog'] ?? null;
        $catalog = [];
        if ($envelopes !== null && $catalogIn !== null) {
            if (!is_array($catalogIn)) throw new ApiException(400, 'INVALID_REQUEST', 'catalog is invalid');
            foreach ($catalogIn as $item) {
                $catalog[] = Validator::sealedUseOnlyCatalogEntry(Validator::object($item));
            }
        }
        $this->transaction(function () use ($device, $shareId, $capsules, $catalog, $envelopes): void {
            $query = $this->pdo->prepare('SELECT * FROM use_only_shares WHERE share_id = ? FOR UPDATE');
            $query->execute([$shareId]);
            $row = $query->fetch();
            if (!$row || $row['owner_user_id'] !== $device['userId'] || $row['revoked_at'] !== null) {
                throw new ApiException(404, 'NOT_FOUND', 'Share not found');
            }
            if ($envelopes === null) {
                throw new ApiException(409, 'REVISION_CONFLICT', 'Legacy catalog writes are disabled');
            }
            $next = (int)$row['revision'] + 1;
            $fillKeys = $capsules === [] ? [] : $this->selectedActiveFillKeys((string)$row['recipient_user_id'], $capsules);
            $existing = $this->pdo->prepare('SELECT entry_ref FROM use_only_catalog_entries WHERE share_id = ?');
            $existing->execute([$shareId]);
            $previous = array_fill_keys($existing->fetchAll(PDO::FETCH_COLUMN), true);
            $this->matchCatalogEnvelopes($envelopes, $capsules, $fillKeys, $next);
            $entries = array_column($catalog, null, 'entry_ref');
            if ($entries === [] || count($entries) !== count($catalog) || array_diff_key($previous, $entries) !== []) {
                throw new ApiException(400, 'INVALID_REQUEST', 'The complete catalog is required');
            }
            if ($fillKeys === [] && array_filter($entries, fn(array $entry): bool => $entry['usable']) !== []) {
                throw new ApiException(400, 'INVALID_REQUEST', 'Active catalog entries require credential capsules');
            }
            foreach ($capsules as $capsule) {
                if (!($entries[$capsule['entry_ref']]['usable'] ?? false)) {
                    throw new ApiException(400, 'INVALID_REQUEST', 'Capsule has no active catalog entry');
                }
            }
            $affected = [];
            foreach ($catalog as $entry) if ($entry['usable']) $affected[$entry['entry_ref']] = true;
            foreach ($capsules as $capsule) $affected[$capsule['entry_ref']] = true;
            $insertCatalog = $this->pdo->prepare('INSERT INTO use_only_catalog_entries
                (share_id, entry_ref, schema_version, access_mode, usable, revision)
                VALUES (?, ?, 2, \'use_only\', ?, ?)
                ON DUPLICATE KEY UPDATE schema_version = 2, usable = VALUES(usable), revision = VALUES(revision)');
            $required = [];
            foreach ($catalog as $entry) {
                if ($entry['share_id'] !== $shareId || $entry['revision'] !== $next) {
                    throw new ApiException(400, 'INVALID_REQUEST', 'catalog share or revision mismatch');
                }
                $insertCatalog->execute([$shareId, $entry['entry_ref'], $entry['usable'] ? 1 : 0, $next]);
            }
            foreach (array_keys($affected) as $entryRef) {
                foreach ($fillKeys as $fill) {
                    $required[$entryRef . ':' . $fill['device_id']] = $fill;
                }
            }
            $existing = $this->pdo->prepare('SELECT entry_ref FROM use_only_catalog_entries WHERE share_id = ?');
            $existing->execute([$shareId]);
            $known = [];
            foreach ($existing->fetchAll() as $item) $known[(string)$item['entry_ref']] = true;
            $lockCapsule = $this->pdo->prepare('SELECT capsule_revision, ciphertext_sha256 FROM use_only_credential_capsules
                WHERE share_id = ? AND entry_ref = ? AND recipient_device_id = ? FOR UPDATE');
            $upsert = $this->pdo->prepare('INSERT INTO use_only_credential_capsules
                (share_id, entry_ref, recipient_device_id, device_fill_key_id, schema_version, capsule_revision,
                algorithm, sender_public_key, salt, nonce, ciphertext, ciphertext_sha256, catalog_envelope_json)
                VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)
                ON DUPLICATE KEY UPDATE device_fill_key_id = VALUES(device_fill_key_id),
                capsule_revision = VALUES(capsule_revision), sender_public_key = VALUES(sender_public_key),
                salt = VALUES(salt), nonce = VALUES(nonce), ciphertext = VALUES(ciphertext),
                ciphertext_sha256 = VALUES(ciphertext_sha256), catalog_envelope_json = VALUES(catalog_envelope_json)');
            foreach ($capsules as $capsule) {
                if ($capsule['share_id'] !== $shareId) throw new ApiException(400, 'INVALID_REQUEST', 'capsule share_id mismatch');
                if (!isset($known[$capsule['entry_ref']])) {
                    throw new ApiException(400, 'INVALID_REQUEST', 'capsule entry_ref is not in catalog');
                }
                $lockCapsule->execute([$shareId, $capsule['entry_ref'], $capsule['recipient_device_id']]);
                $previous = $lockCapsule->fetch() ?: null;
                if (is_array($previous)) {
                    $previousRevision = (int)$previous['capsule_revision'];
                    if ($capsule['capsule_revision'] < $previousRevision) {
                        throw new ApiException(409, 'REVISION_CONFLICT', 'capsule_revision downgrade is not allowed');
                    }
                    if ($capsule['capsule_revision'] === $previousRevision) {
                        if (hash_equals((string)$previous['ciphertext_sha256'], $capsule['ciphertext_sha256'])) {
                            unset($required[$capsule['entry_ref'] . ':' . $capsule['recipient_device_id']]);
                            continue;
                        }
                        throw new ApiException(409, 'CONFLICT', 'capsule ciphertext conflict');
                    }
                }
                unset($required[$capsule['entry_ref'] . ':' . $capsule['recipient_device_id']]);
                $upsert->execute([$shareId, $capsule['entry_ref'], $capsule['recipient_device_id'],
                    $capsule['device_fill_key_id'], $capsule['capsule_revision'], $capsule['algorithm'],
                    $capsule['sender_public_key'], $capsule['salt'], $capsule['nonce'],
                    $capsule['ciphertext'], $capsule['ciphertext_sha256'],
                    json_encode($envelopes[$this->catalogEnvelopeIndex($capsule)], JSON_THROW_ON_ERROR)]);
            }
            if ($required !== []) {
                throw new ApiException(400, 'INVALID_REQUEST', 'capsule required for every selected recipient device');
            }
            $this->pdo->prepare('UPDATE use_only_shares SET revision = ? WHERE share_id = ?')->execute([$next, $shareId]);
            $this->pdo->prepare('UPDATE use_only_catalog_entries SET revision = ? WHERE share_id = ?')->execute([$next, $shareId]);
        });
        $this->respond(['share_id' => $shareId, 'updated' => true]);
    }

    private function getUseOnlyFillStatus(): void
    {
        $device = $this->authenticate();
        if ($device['scope'] !== 'full') throw new ApiException(403, 'FORBIDDEN', 'Full device scope is required');
        $query = $this->queryParameters();
        $this->onlyKeys($query, ['share_id', 'entry_ref']);
        $shareId = Validator::uuid($query['share_id'] ?? null, 'share_id');
        $entryRef = Validator::uuid($query['entry_ref'] ?? null, 'entry_ref');
        $this->respond($this->useOnlyFillLookup($device, $shareId, $entryRef, false));
    }

    private function getUseOnlyFillCapsule(): void
    {
        $device = $this->authenticate();
        if ($device['scope'] !== 'full') throw new ApiException(403, 'FORBIDDEN', 'Full device scope is required');
        $query = $this->queryParameters();
        $this->onlyKeys($query, ['share_id', 'entry_ref']);
        $shareId = Validator::uuid($query['share_id'] ?? null, 'share_id');
        $entryRef = Validator::uuid($query['entry_ref'] ?? null, 'entry_ref');
        $this->respond($this->useOnlyFillLookup($device, $shareId, $entryRef, true));
    }

    /** @param array{deviceId:string,userId:string,organizationId:string,role:string,scope:string,status:string} $device
     *  @return array<string, mixed> */
    private function useOnlyFillLookup(array $device, string $shareId, string $entryRef, bool $includeCapsule): array
    {
        $share = $this->loadUseOnlyShare($shareId);
        if ($share['recipient_user_id'] !== $device['userId']) {
            throw new ApiException(404, 'NOT_FOUND', 'Share not found');
        }
        $resultCode = 'OK';
        if ($share['revoked_at'] !== null) $resultCode = 'SHARE_REVOKED';
        $fill = $this->pdo->prepare('SELECT * FROM device_fill_keys WHERE device_id = ?');
        $fill->execute([$device['deviceId']]);
        $fillRow = $fill->fetch() ?: null;
        $deviceRevokedQuery = $this->pdo->prepare('SELECT revoked_at FROM devices WHERE device_id = ?');
        $deviceRevokedQuery->execute([$device['deviceId']]);
        $deviceRow = $deviceRevokedQuery->fetch();
        $deviceRevoked = !$deviceRow || $deviceRow['revoked_at'] !== null;
        if ($deviceRevoked) $resultCode = 'DEVICE_REVOKED';
        elseif (!$fillRow || $fillRow['revoked_at'] !== null) $resultCode = 'DEVICE_NOT_REGISTERED';
        $capsuleQuery = $this->pdo->prepare('SELECT * FROM use_only_credential_capsules
            WHERE share_id = ? AND entry_ref = ? AND recipient_device_id = ?');
        $capsuleQuery->execute([$shareId, $entryRef, $device['deviceId']]);
        $capsule = $capsuleQuery->fetch() ?: null;
        if ($resultCode === 'OK' && $capsule === null) $resultCode = 'CAPSULE_NOT_READY';
        if ($resultCode === 'OK' && is_array($capsule) && is_array($fillRow) &&
            $capsule['device_fill_key_id'] !== $fillRow['device_fill_key_id']) {
            $resultCode = 'CAPSULE_NOT_READY';
        }
        if ($resultCode === 'OK' && is_array($capsule) &&
            (int)$capsule['capsule_revision'] !== (int)$share['revision']) {
            $resultCode = 'CAPSULE_NOT_READY';
        }
        $catalogQuery = $this->pdo->prepare('SELECT schema_version, usable, revision FROM use_only_catalog_entries
            WHERE share_id = ? AND entry_ref = ?');
        $catalogQuery->execute([$shareId, $entryRef]);
        $catalogRow = $catalogQuery->fetch() ?: null;
        $catalogOk = is_array($catalogRow) && (int)$catalogRow['schema_version'] === 2 && (int)$catalogRow['usable'] === 1 &&
            (int)$catalogRow['revision'] === (int)$share['revision'];
        if ($resultCode === 'OK' && !$catalogOk) $resultCode = 'CAPSULE_NOT_READY';
        if ($resultCode === 'OK') {
            $envelope = $capsule['catalog_envelope_json'] === null ? null
                : json_decode((string)$capsule['catalog_envelope_json'], true, 16, JSON_THROW_ON_ERROR);
            if ($envelope === null || $envelope['key_generation'] !== (int)$fillRow['key_generation'] ||
                $envelope['catalog_revision'] !== (int)$share['revision']) {
                $resultCode = 'CAPSULE_NOT_READY';
            }
        }
        $status = [
            'share_id' => $shareId,
            'entry_ref' => $entryRef,
            'share_active' => $share['revoked_at'] === null,
            'device_active' => !$deviceRevoked,
            'fill_key_active' => is_array($fillRow) && $fillRow['revoked_at'] === null,
            'capsule_ready' => is_array($capsule) && $resultCode === 'OK',
            'revision' => (int)$share['revision'],
            'result_code' => $resultCode,
        ];
        if (!$includeCapsule || $resultCode !== 'OK' || !is_array($capsule)) return $status;
        $status['capsule'] = [
            'schema_version' => 1,
            'share_id' => $capsule['share_id'],
            'entry_ref' => $capsule['entry_ref'],
            'recipient_device_id' => $capsule['recipient_device_id'],
            'device_fill_key_id' => $capsule['device_fill_key_id'],
            'capsule_revision' => (int)$capsule['capsule_revision'],
            'algorithm' => $capsule['algorithm'],
            'sender_public_key' => $capsule['sender_public_key'],
            'salt' => $capsule['salt'],
            'nonce' => $capsule['nonce'],
            'ciphertext' => $capsule['ciphertext'],
            'ciphertext_sha256' => $capsule['ciphertext_sha256'],
        ];
        return $status;
    }

    private function selectedActiveFillKeys(string $userId, array $capsules): array
    {
        $active = array_column($this->activeFillKeysForUser($userId), null, 'device_id');
        if ($active === []) {
            throw new ApiException(409, 'DEVICE_NOT_REGISTERED', '相手の端末登録後に共有してください');
        }
        $selected = [];
        foreach ($capsules as $capsule) {
            $deviceId = $capsule['recipient_device_id'];
            $fill = $active[$deviceId] ?? null;
            if ($fill === null || $fill['device_fill_key_id'] !== $capsule['device_fill_key_id']) {
                throw new ApiException(400, 'INVALID_REQUEST', 'capsule device or fill key is not active for the recipient');
            }
            $selected[$deviceId] = $fill;
        }
        return $selected;
    }

    /** @return list<array{device_id:string,device_fill_key_id:string,key_generation:int,public_key_base64url:string,signature?:string}> */
    private function activeFillKeysForUser(string $userId): array
    {
        $query = $this->pdo->prepare("SELECT k.device_id, k.device_fill_key_id, k.key_generation, k.public_key_base64url, k.signature
            FROM device_fill_keys k
            JOIN devices d ON d.device_id = k.device_id
            WHERE k.user_id = ? AND k.revoked_at IS NULL AND d.revoked_at IS NULL AND d.scope = 'full'");
        $query->execute([$userId]);
        $rows = [];
        foreach ($query->fetchAll() as $row) {
            $rows[] = [
                'device_id' => (string)$row['device_id'],
                'device_fill_key_id' => (string)$row['device_fill_key_id'],
                'key_generation' => (int)$row['key_generation'],
                'public_key_base64url' => (string)$row['public_key_base64url'],
                ...($row['signature'] === null ? [] : ['signature' => $row['signature']]),
            ];
        }
        return $rows;
    }

    /** @return array<string, mixed> */
    private function loadUseOnlyShare(string $shareId): array
    {
        $query = $this->pdo->prepare('SELECT * FROM use_only_shares WHERE share_id = ?');
        $query->execute([$shareId]);
        $row = $query->fetch();
        if (!$row) throw new ApiException(404, 'NOT_FOUND', 'Share not found');
        return $row;
    }

    /** @return list<array<string, mixed>> */
    private function loadUseOnlyCatalog(string $shareId, bool $shareActive): array
    {
        $query = $this->pdo->prepare('SELECT share_id, entry_ref, schema_version, usable, revision
            FROM use_only_catalog_entries WHERE share_id = ?');
        $query->execute([$shareId]);
        $out = [];
        foreach ($query->fetchAll() as $row) {
            $out[] = $this->serializeUseOnlyCatalogEntry($row, $shareActive, (int)$row['schema_version'], (int)$row['revision']);
        }
        return $out;
    }

    private function serializeUseOnlyCatalogEntry(array $row, bool $active, int $schemaVersion, int $revision): array
    {
        return [
            'schema_version' => $schemaVersion,
            'share_id' => $row['share_id'],
            'entry_ref' => $row['entry_ref'],
            'access_mode' => 'use_only',
            'usable' => $schemaVersion === 2 && (int)$row['usable'] === 1 && $active,
            'revision' => $revision,
        ];
    }

    /** @param array<string, mixed> $row @return array<string, mixed> */
    private function serializeUseOnlyShare(array $row): array
    {
        return [
            'schema_version' => 2,
            'share_id' => $row['share_id'],
            'owner_user_id' => $row['owner_user_id'],
            'recipient_user_id' => $row['recipient_user_id'],
            'scope_kind' => $row['scope_kind'],
            'scope_root_id' => $row['scope_root_id'],
            'access_mode' => 'use_only',
            'created_at' => $row['created_at'],
            'revoked_at' => $row['revoked_at'],
            'revision' => (int)$row['revision'],
        ];
    }

    /** @param array<string,mixed> $body @param list<string> $allowed */
    private function onlyKeys(array $body, array $allowed): void
    {
        foreach (array_keys($body) as $key) {
            if (!in_array($key, $allowed, true)) {
                throw new ApiException(400, 'INVALID_REQUEST', 'Request body contains unsupported fields');
            }
        }
    }

    private function base64UrlBytes(mixed $value, int $length, string $field): string
    {
        $decoded = Security::decodeBase64Url($value);
        if (!is_string($value) || $decoded === null || strlen($decoded) !== $length) {
            throw new ApiException(400, 'INVALID_REQUEST', "{$field} is invalid");
        }
        return $value;
    }

    private function p256PublicKey(mixed $value, string $field): string
    {
        $encoded = $this->base64UrlBytes($value, 65, $field);
        $decoded = Security::decodeBase64Url($encoded);
        if ($decoded === null || ord($decoded[0]) !== 4) throw new ApiException(400, 'INVALID_REQUEST', "{$field} is invalid");
        return $encoded;
    }

    private function pairingClientType(mixed $value): string
    {
        if (!is_string($value) || !in_array($value, ['iphone', 'ipad', 'android', 'desktop', 'browser'], true)) {
            throw new ApiException(400, 'INVALID_REQUEST', 'clientType is invalid');
        }
        return $value;
    }

    private function encryptedTransferJson(mixed $value, string $senderPublicKey, string $recipientPublicKey): string
    {
        $transfer = Validator::object($value);
        $this->onlyKeys($transfer, ['format', 'version', 'algorithm', 'senderPublicKey', 'recipientPublicKey',
            'salt', 'iv', 'ciphertext']);
        if (($transfer['format'] ?? null) !== 'key-vault-device-transfer' || ($transfer['version'] ?? null) !== 2 ||
            ($transfer['algorithm'] ?? null) !== 'ECDH-P256+HKDF-SHA256+AES-256-GCM' ||
            ($transfer['senderPublicKey'] ?? null) !== $senderPublicKey ||
            ($transfer['recipientPublicKey'] ?? null) !== $recipientPublicKey) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Encrypted transfer identity is invalid');
        }
        $this->base64UrlBytes($transfer['salt'] ?? null, 32, 'salt');
        $this->base64UrlBytes($transfer['iv'] ?? null, 12, 'iv');
        $ciphertext = Security::decodeBase64Url($transfer['ciphertext'] ?? null);
        $maximum = $this->config->maxEnvelopeBytes * 2 + 131_072;
        if ($ciphertext === null || strlen($ciphertext) < 16 || strlen($ciphertext) > $maximum) {
            throw new ApiException(400, 'INVALID_REQUEST', 'ciphertext is invalid');
        }
        return json_encode($transfer, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    }

    private function staffProtocolVersion(mixed $value): int
    {
        if ($value === 1 || $value === 2) return $value;
        throw new ApiException(400, 'INVALID_REQUEST', 'Staff provisioning version is invalid');
    }

    private function encryptedStaffBundleJson(mixed $value,string $senderPublicKey,string $recipientPublicKey,int $version):string
    {
        $bundle=Validator::object($value);$this->onlyKeys($bundle,['format','version','algorithm','senderPublicKey','recipientPublicKey','salt','iv','ciphertext']);
        if(($bundle['format']??null)!=='key-vault-staff-provisioning'||($bundle['version']??null)!==$version||($bundle['algorithm']??null)!=='ECDH-P256+HKDF-SHA256+AES-256-GCM'||($bundle['senderPublicKey']??null)!==$senderPublicKey||($bundle['recipientPublicKey']??null)!==$recipientPublicKey)throw new ApiException(400,'INVALID_REQUEST','Encrypted staff provisioning identity is invalid');
        $this->base64UrlBytes($bundle['salt']??null,32,'salt');$this->base64UrlBytes($bundle['iv']??null,12,'iv');$cipher=Security::decodeBase64Url($bundle['ciphertext']??null);if($cipher===null||strlen($cipher)<16||strlen($cipher)>$this->config->maxEnvelopeBytes*2+131_072)throw new ApiException(400,'INVALID_REQUEST','ciphertext is invalid');
        return json_encode($bundle,JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE|JSON_THROW_ON_ERROR);
    }

    private function encryptedOwnerTransferJson(mixed $value,string $senderPublicKey,string $recipientPublicKey):string
    {
        $bundle=Validator::object($value);$this->onlyKeys($bundle,['format','version','algorithm','senderPublicKey','recipientPublicKey','salt','iv','ciphertext']);
        if(($bundle['format']??null)!=='key-vault-owner-transfer'||($bundle['version']??null)!==2||
            ($bundle['algorithm']??null)!=='ECDH-P256+HKDF-SHA256+AES-256-GCM'||
            ($bundle['senderPublicKey']??null)!==$senderPublicKey||($bundle['recipientPublicKey']??null)!==$recipientPublicKey) {
            throw new ApiException(400,'INVALID_REQUEST','Encrypted Owner transfer identity is invalid');
        }
        $this->base64UrlBytes($bundle['salt']??null,32,'salt');$this->base64UrlBytes($bundle['iv']??null,12,'iv');
        $cipher=Security::decodeBase64Url($bundle['ciphertext']??null);
        if($cipher===null||strlen($cipher)<16||strlen($cipher)>$this->config->maxEnvelopeBytes+65_536) {
            throw new ApiException(400,'INVALID_REQUEST','ciphertext is invalid');
        }
        return json_encode($bundle,JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE|JSON_THROW_ON_ERROR);
    }

    private function wrappedKeyJson(mixed $value,string $type,string $id):string
    {
        $wrapped=Validator::object($value);$this->onlyKeys($wrapped,['recipientType','recipientId','algorithm','iv','ciphertext']);
        if(($wrapped['recipientType']??null)!==$type||($wrapped['recipientId']??null)!==$id||($wrapped['algorithm']??null)!=='AES-GCM'||Security::decodedBase64UrlLength($wrapped['iv']??null)!==12||Security::decodedBase64UrlLength($wrapped['ciphertext']??null)!==48)throw new ApiException(400,'INVALID_REQUEST','Encrypted key wrap is invalid');
        return json_encode($wrapped,JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE|JSON_THROW_ON_ERROR);
    }

    /** @param array<string,mixed> $envelope */
    // Stored envelopes are decoded as objects, so each wrapped key may arrive as stdClass rather than an array.
    private function hasWrap(array $envelope,string $type,string $id):bool
    {foreach(($envelope['wrappedKeys']??[])as$item){if(is_object($item))$item=get_object_vars($item);if(is_array($item)&&($item['recipientType']??null)===$type&&($item['recipientId']??null)===$id&&($item['algorithm']??null)==='AES-GCM')return true;}return false;}

    /** @param array<string,mixed> $candidate @param array<string,mixed> $current */
    private function assertSharedProvisioningUnchanged(array $candidate,array $current):void
    {
        Validator::assertEnvelopeVersionCanAdvance($candidate, $current);
        foreach(['format','formatVersion','vaultId','spaceId','kdf','payload','payloadHash']as$key){if(json_encode($candidate[$key]??null)!==json_encode($current[$key]??null))throw new ApiException(409,'REVISION_CONFLICT','Shared Space changed during staff provisioning');}
        $candidateWraps=$candidate['wrappedKeys']??[];$currentWraps=$current['wrappedKeys']??[];foreach($currentWraps as$wrapped){$needle=json_encode($wrapped,JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE|JSON_THROW_ON_ERROR);$found=false;foreach($candidateWraps as$item){if(json_encode($item,JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE|JSON_THROW_ON_ERROR)===$needle)$found=true;}if(!$found)throw new ApiException(400,'INVALID_REQUEST','Existing shared key wraps must be preserved');}if(count($candidateWraps)!==count($currentWraps)+1)throw new ApiException(400,'INVALID_REQUEST','Staff provisioning may add exactly one shared key wrap');
    }

    /** @return array<string,mixed>|null */
    private function currentStaffProvisioning(string $invitationId,bool $forUpdate):?array
    {$query=$this->pdo->prepare('SELECT p.*, i.staff_protocol_version FROM staff_provisionings p JOIN invitations i ON i.invitation_id=p.invitation_id WHERE p.invitation_id=?'.($forUpdate?' FOR UPDATE':''));$query->execute([$invitationId]);$row=$query->fetch();if(!$row)return null;if(in_array($row['state'],['key-ready','owner-provisioned','staff-wrapped'],true)&&strcmp((string)$row['expires_at'],$this->now())<=0){$update=$this->pdo->prepare("UPDATE staff_provisionings SET state='expired' WHERE invitation_id=? AND state IN('key-ready','owner-provisioned','staff-wrapped')");$update->execute([$invitationId]);$row['state']='expired';}return$row;}

    /** @return array<string,mixed> */
    private function authenticateStaffProvisioning(string $invitationId,bool $forUpdate,bool $readStatus=false):array
    {$authorization=$this->header('Authorization')??'';$token=str_starts_with($authorization,'Provisioning ')?substr($authorization,13):'';$decoded=Security::decodeBase64Url($token);if($decoded===null||strlen($decoded)!==32)throw new ApiException(404,'NOT_FOUND','Staff provisioning is invalid or expired');$row=$this->currentStaffProvisioning($invitationId,$forUpdate);if(!$row||((!$readStatus||(int)$row['staff_protocol_version']!==2)&&in_array($row['state'],['expired','cancelled'],true))||!Security::safeHashEquals(Security::tokenHash($token),(string)$row['provisioning_token_hash']))throw new ApiException(404,'NOT_FOUND','Staff provisioning is invalid or expired');return$row;}

    /** @return array<string,mixed>|null */
    private function currentOwnerTransfer(string $transferId,bool $forUpdate):?array
    {
        $query=$this->pdo->prepare('SELECT * FROM owner_transfers WHERE transfer_id=?'.($forUpdate?' FOR UPDATE':''));
        $query->execute([$transferId]);$row=$query->fetch();if(!$row)return null;
        if(in_array($row['state'],['pending','target-ready','owner-provisioned','target-wrapped'],true)&&
            strcmp((string)$row['expires_at'],$this->now())<=0){
            $update=$this->pdo->prepare("UPDATE owner_transfers SET state='expired', rotation_candidate_json=NULL WHERE transfer_id=?
                AND state IN('pending','target-ready','owner-provisioned','target-wrapped')");
            $update->execute([$transferId]);$row['state']='expired';
        }
        return$row;
    }

    /** @param array<string,mixed>|null $row @return array<string,mixed> */
    private function serializeOwnerTransfer(?array $row):array
    {
        if(!$row)throw new ApiException(404,'NOT_FOUND','Owner transfer not found');
        $result=['transferId'=>$row['transfer_id'],'state'=>$row['state'],'organizationId'=>$row['organization_id'],
            'oldOwnerUserId'=>$row['old_owner_user_id'],'targetUserId'=>$row['target_user_id'],'expiresAt'=>$row['expires_at']];
        foreach (['target_device_id'=>'targetDeviceId','target_device_name'=>'targetDeviceName',
            'recipient_confirmation'=>'recipientConfirmation','sender_confirmation'=>'senderConfirmation'] as $column=>$field) {
            if ($row[$column] !== null) $result[$field] = $row[$column];
        }
        if($row['target_public_key']!==null)$result['targetPublicKey']=$row['target_public_key'];
        if($row['target_signing_key_json']!==null)$result['targetSigningKey']=$this->decodeStoredJson((string)$row['target_signing_key_json']);
        if($row['owner_public_key']!==null)$result['ownerPublicKey']=$row['owner_public_key'];
        if($row['encrypted_owner_bundle_json']!==null)$result['encryptedOwnerBundle']=$this->decodeStoredJson((string)$row['encrypted_owner_bundle_json']);
        if($row['wrapped_management_key_json']!==null)$result['wrappedManagementKey']=$this->decodeStoredJson((string)$row['wrapped_management_key_json']);
        if ($row['rotation_candidate_json'] !== null && $row['state'] === 'target-wrapped') {
            $candidate = $this->decodeStoredJson($row['rotation_candidate_json']);
            $result['rotationCandidate'] = array_intersect_key($candidate, array_flip(['record', 'signature', 'rotationDigest']));
        }
        return$result;
    }

    /** @return array<string,mixed>|null */
    private function pairingRow(string $pairingId, bool $forUpdate): ?array
    {
        $statement = $this->pdo->prepare('SELECT * FROM device_pairings WHERE pairing_id = ?' . ($forUpdate ? ' FOR UPDATE' : ''));
        $statement->execute([$pairingId]);
        $row = $statement->fetch();
        return $row ?: null;
    }

    /** @return array<string,mixed>|null */
    private function currentPairing(string $pairingId, bool $forUpdate): ?array
    {
        $row = $this->pairingRow($pairingId, $forUpdate);
        $approval = ($row['state'] ?? null) === 'approved' ? $this->storedPairingRecovery($row) : null;
        $approvalExpired = $approval !== null && $approval['expiresAt'] <= (int) floor(microtime(true) * 1000);
        if ($row && in_array($row['state'], ['pending', 'joined', 'approved'], true) &&
            ($approvalExpired || strcmp((string)$row['expires_at'], $this->now()) <= 0)) {
            $update = $this->pdo->prepare("UPDATE device_pairings SET state = 'expired', recovery_approval_json = NULL, encrypted_transfer_json = NULL
                WHERE pairing_id = ? AND state IN ('pending', 'joined', 'approved')");
            $update->execute([$pairingId]);
            $row['state'] = 'expired';
        }
        return $row;
    }

    /** @param array<string,mixed> $row */
    private function storedPairingRecovery(array $row): ?array
    {
        if (!is_string($row['recovery_approval_json'])) return null;
        $proof = $this->decodeStoredJson($row['recovery_approval_json']);
        if (isset($proof['sharedSpace'])) $proof['sharedSpace'] = Validator::object($proof['sharedSpace']);
        return $proof;
    }

    private function hasActiveFullDevice(string $userId): bool
    {
        $lock = $this->pdo->inTransaction() ? ' FOR UPDATE' : '';
        $query = $this->pdo->prepare("SELECT 1 FROM devices WHERE user_id = ? AND scope = 'full' AND revoked_at IS NULL LIMIT 1" . $lock);
        $query->execute([$userId]);
        return $query->fetchColumn() !== false;
    }

    private function lockPairingUser(string $pairingId): void
    {
        $row = $this->pairingRow($pairingId, false);
        if (!$row) return;
        // Serializes two recovery approvals for the same staff member at finalization.
        $lock = $this->pdo->prepare('SELECT user_id FROM users WHERE user_id = ? FOR UPDATE');
        $lock->execute([$row['user_id']]);
        $lock->fetchColumn();
    }

    private function validatePairingRecovery(array $row, ?array $proof): void
    {
        $lock = $this->pdo->inTransaction() ? ' FOR UPDATE' : '';
        $actorQuery = $this->pdo->prepare("SELECT d.device_id, u.user_id, u.role FROM devices d
            JOIN users u ON u.user_id = d.user_id WHERE d.device_id = ? AND u.organization_id = ?
            AND d.scope = 'full' AND d.revoked_at IS NULL AND u.status = 'active'" . $lock);
        $actorQuery->execute([$row['initiated_by_device_id'], $row['organization_id']]);
        $actor = $actorQuery->fetch();
        $targetQuery = $this->pdo->prepare("SELECT role FROM users WHERE user_id = ? AND organization_id = ? AND status = 'active'" . $lock);
        $targetQuery->execute([$row['user_id'], $row['organization_id']]);
        $targetRole = $targetQuery->fetchColumn();
        if (!$actor || $targetRole === false) throw new ApiException(404, 'NOT_FOUND', 'Pairing request not found');
        if ($actor['user_id'] === $row['user_id']) {
            if ($proof !== null) throw new ApiException(400, 'INVALID_REQUEST', 'Recovery approval is not expected');
            return;
        }
        if (!isset($proof['sharedSpace']) || $actor['role'] !== 'owner' || $targetRole === 'owner' || $row['pairing_mode'] !== 'new-device' ||
            $this->hasActiveFullDevice($row['user_id'])) {
            throw new ApiException(403, 'FORBIDDEN', 'Staff device recovery approval is required');
        }
        $ownerKey = $this->confirmedRecipientSigningKey([
            'organizationId' => $row['organization_id'], 'userId' => $actor['user_id'], 'deviceId' => $actor['device_id'],
        ]);
        $deviceKey = Security::decodeBase64Url($row['new_device_signing_public_key']);
        $transferKey = Security::decodeBase64Url($row['new_device_public_key']);
        $expiresAt = $proof['expiresAt'];
        $shared = $proof['sharedSpace'];
        $now = (int) floor(microtime(true) * 1000);
        if ($ownerKey && $deviceKey !== null && strlen($deviceKey) === 32 && $transferKey !== null &&
            strlen($transferKey) === 65 && $transferKey[0] === chr(4) &&
            is_int($expiresAt) && $expiresAt > $now && $expiresAt - $now <= 600_000) {
            $bytes = json_encode(['key-vault/staff-device-recovery/v1', $row['organization_id'], $row['pairing_id'],
                $row['user_id'], hash('sha256', $deviceKey), hash('sha256', $transferKey), $expiresAt,
                [$shared['id'], $shared['revision']]],
                JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
            if (Security::verifyEd25519($bytes, $proof['signature'], $ownerKey)) {
                $access = $this->pdo->prepare("SELECT 1 FROM spaces s JOIN space_members m ON m.space_id = s.space_id
                    WHERE s.space_id = ? AND s.organization_id = ? AND s.kind = 'shared' AND s.revision = ? AND m.user_id = ?" . $lock);
                $access->execute([$shared['id'], $row['organization_id'], $shared['revision'], $row['user_id']]);
                if ($access->fetchColumn() !== false) return;
                throw new ApiException(409, 'REVISION_CONFLICT', 'The staff member cannot recover this shared revision');
            }
        }
        throw new ApiException(403, 'FORBIDDEN', 'Staff device recovery approval is invalid or expired');
    }

    /** @param array<string,mixed> $row */
    private function verifyPairingCode(array $row, string $code): bool
    {
        return Security::safeHashEquals(Security::tokenHash($code), (string)$row['code_hash']);
    }

    /** @param array{deviceId:string,userId:string,organizationId:string,role:string,scope:string,status:string} $device @param array<string,mixed> $row */
    private function mayManagePairing(array $device, array $row): bool
    {
        return $row['organization_id'] === $device['organizationId'] &&
            $row['initiated_by_device_id'] === $device['deviceId'];
    }

    /** @param array<string,mixed> $row @return array<string,mixed> */
    private function serializePairing(array $row): array
    {
        $mode = $row['pairing_mode'] === 'reconnect-current' ? 'reconnect-current' : 'new-device';
        $result = ['pairingId' => $row['pairing_id'], 'state' => $row['state'],
            'organizationId' => $row['organization_id'], 'userId' => $row['user_id'], 'mode' => $mode,
            ...($mode === 'reconnect-current' ? ['targetDeviceId' => $row['target_device_id']] : []),
            'expiresAt' => $row['expires_at'],
            ...($row['sender_public_key'] ? ['senderPublicKey' => $row['sender_public_key']] : []),
            ...($row['recipient_confirmation'] ? ['recipientConfirmation' => $row['recipient_confirmation']] : [])];
        if ($row['new_device_id'] !== null || ($mode === 'reconnect-current' && $row['new_device_public_key'] !== null)) {
            $result['newDevice'] = ['deviceId' => $mode === 'reconnect-current' ? $row['target_device_id'] : $row['new_device_id'], 'deviceName' => $row['new_device_name'],
                'clientType' => $row['client_type'], 'publicKey' => $row['new_device_public_key']];
            if ($row['new_device_signing_public_key'] !== null) {
                $result['newDevice']['signingPublicKey'] = $row['new_device_signing_public_key'];
            }
        }
        return $result;
    }

    /** @return array<string,string> */
    private function queryParameters(): array
    {
        $query = parse_url((string)($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_QUERY);
        if ($query === null || $query === '') return [];
        if (!is_string($query) || strlen($query) > 512) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Request query is invalid');
        }
        $result = [];
        foreach (explode('&', $query) as $part) {
            if ($part === '' || substr_count($part, '=') !== 1 || preg_match('/%(?![0-9a-f]{2})/i', $part) === 1) {
                throw new ApiException(400, 'INVALID_REQUEST', 'Request query is invalid');
            }
            [$encodedKey, $encodedValue] = explode('=', $part, 2);
            $key = rawurldecode($encodedKey);
            $value = rawurldecode($encodedValue);
            if ($key === '' || array_key_exists($key, $result)) {
                throw new ApiException(400, 'INVALID_REQUEST', 'Request query is invalid');
            }
            $result[$key] = $value;
        }
        return $result;
    }

    private function unsignedSafeInteger(mixed $value, string $field): int
    {
        if (!is_string($value) || preg_match('/^(?:0|[1-9][0-9]{0,15})$/D', $value) !== 1) {
            throw new ApiException(400, 'INVALID_REQUEST', "{$field} is invalid");
        }
        $decoded = (int)$value;
        if ($decoded > 9_007_199_254_740_991) {
            throw new ApiException(400, 'INVALID_REQUEST', "{$field} is invalid");
        }
        return $decoded;
    }

    private function unsignedSafeIntegerValue(mixed $value, string $field, int $minimum = 0): int
    {
        if (!is_int($value) || !is_int($minimum) || $value < $minimum || $value > 9_007_199_254_740_991) {
            throw new ApiException(400, 'INVALID_REQUEST', "{$field} is invalid");
        }
        return $value;
    }

    private function requiredIfMatchRevision(string $label = 'revocation revision'): int
    {
        $match = $this->header('If-Match') ?? '';
        if (preg_match('/^"?(0|[1-9][0-9]{0,15})"?$/D', $match, $matches) !== 1) {
            throw new ApiException(400, 'INVALID_REQUEST', "If-Match {$label} is required");
        }
        return $this->unsignedSafeInteger($matches[1], "If-Match {$label}");
    }

    /** @param array{deviceId:string,userId:string,organizationId:string} $actor @return array<string,mixed> */
    private function currentSigningDevice(array $actor, string $targetId): array
    {
        $find = $this->pdo->prepare('SELECT d.device_id, d.user_id, d.scope, d.revoked_at, u.organization_id, u.status
            FROM devices d JOIN users u ON u.user_id = d.user_id WHERE d.device_id = ? FOR UPDATE');
        $find->execute([$targetId]);
        $row = $find->fetch();
        if (!$row || $targetId !== $actor['deviceId'] || $row['user_id'] !== $actor['userId'] ||
            $row['organization_id'] !== $actor['organizationId'] || $row['scope'] !== 'full' ||
            $row['revoked_at'] !== null) throw new ApiException(404, 'NOT_FOUND', 'Device not found');
        return $row;
    }

    /** @param list<mixed> $values */
    private function rowHash(array $values): string
    {
        return hash('sha256', json_encode($values,
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR));
    }

    private function revocationStateRowHash(string $organizationId, string $userId, int $revision,
        int $minimumEpoch, string $updatedAt): string
    {
        return $this->rowHash(['user_revocation_state', 1, $organizationId, $userId, $revision, $minimumEpoch, $updatedAt]);
    }

    private function signingKeyRowHash(string $organizationId, string $userId, string $deviceId,
        string $signingKeyId, int $keyGeneration, string $publicKey, int $minimumEpoch, int $registryRevision,
        string $operationId, string $createdAt, string $updatedAt): string
    {
        return $this->rowHash(['device_signing_keys', 1, $organizationId, $userId, $deviceId, $signingKeyId,
            $keyGeneration, 'Ed25519', $publicKey, $minimumEpoch, $registryRevision, $operationId, $createdAt, $updatedAt]);
    }

    private function revocationRowHash(string $organizationId, string $userId, string $deviceId,
        string $signingKeyId, int $revision, int $minimumEpoch, string $revokedAt, string $actorDeviceId): string
    {
        return $this->rowHash(['signing_key_revocations', 1, $organizationId, $userId, $deviceId,
            $signingKeyId, $revision, $minimumEpoch, $revokedAt, $actorDeviceId]);
    }

    /** @param array<string,mixed> $row @param array{organizationId:string,userId:string,deviceId:string} $actor */
    private function assertSigningKeyRow(array $row, array $actor): void
    {
        $publicKey = Security::decodeBase64Url($row['public_key_base64url'] ?? null);
        $valid = ($row['organization_id'] ?? null) === $actor['organizationId'] &&
            ($row['user_id'] ?? null) === $actor['userId'] && ($row['device_id'] ?? null) === $actor['deviceId'] &&
            is_string($row['signing_key_id'] ?? null) && preg_match('/^[a-z0-9-]{1,64}$/D', $row['signing_key_id']) === 1 &&
            (int)($row['key_generation'] ?? 0) >= 1 && (int)$row['key_generation'] <= 9_007_199_254_740_991 &&
            ($row['algorithm'] ?? null) === 'Ed25519' && is_string($publicKey) && strlen($publicKey) === 32 &&
            (int)($row['minimum_unlock_epoch'] ?? -1) >= 0 && (int)$row['minimum_unlock_epoch'] <= 9_007_199_254_740_991 &&
            (int)($row['registry_revision'] ?? 0) >= 1 && (int)$row['registry_revision'] <= 9_007_199_254_740_991 &&
            is_string($row['operation_id'] ?? null) &&
            preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/D',
                (string)$row['operation_id']) === 1 &&
            is_string($row['created_at'] ?? null) && is_string($row['updated_at'] ?? null) &&
            is_string($row['row_sha256'] ?? null);
        if (!$valid) throw new ApiException(503, 'INCOMPATIBLE_CLIENT', 'Signing registry row is invalid');
        $expected = $this->signingKeyRowHash($actor['organizationId'], $actor['userId'], $actor['deviceId'],
            (string)$row['signing_key_id'], (int)$row['key_generation'], (string)$row['public_key_base64url'],
            (int)$row['minimum_unlock_epoch'], (int)$row['registry_revision'], (string)$row['operation_id'],
            (string)$row['created_at'], (string)$row['updated_at']);
        if (!hash_equals($expected, (string)$row['row_sha256'])) {
            throw new ApiException(503, 'INCOMPATIBLE_CLIENT', 'Signing registry row failed integrity verification');
        }
    }

    /** @param array<string,mixed> $row */
    private function assertRevocationRow(array $row, string $organizationId, string $userId): void
    {
        $valid = ($row['organization_id'] ?? null) === $organizationId && ($row['user_id'] ?? null) === $userId &&
            is_string($row['device_id'] ?? null) && is_string($row['signing_key_id'] ?? null) &&
            preg_match('/^[a-z0-9-]{1,64}$/D', (string)$row['signing_key_id']) === 1 &&
            (int)($row['revocation_revision'] ?? -1) >= 0 &&
            (int)$row['revocation_revision'] <= 9_007_199_254_740_991 &&
            (int)($row['minimum_epoch'] ?? -1) >= 0 && (int)$row['minimum_epoch'] <= 9_007_199_254_740_991 &&
            is_string($row['revoked_at'] ?? null) && is_string($row['actor_device_id'] ?? null) &&
            is_string($row['row_sha256'] ?? null);
        if (!$valid) throw new ApiException(503, 'INCOMPATIBLE_CLIENT', 'Signing revocation row is invalid');
        $expected = $this->revocationRowHash($organizationId, $userId, (string)$row['device_id'],
            (string)$row['signing_key_id'], (int)$row['revocation_revision'], (int)$row['minimum_epoch'],
            (string)$row['revoked_at'], (string)$row['actor_device_id']);
        if (!hash_equals($expected, (string)$row['row_sha256'])) {
            throw new ApiException(503, 'INCOMPATIBLE_CLIENT', 'Signing revocation row failed integrity verification');
        }
    }

    /** @param array<string,mixed> $row @return array<string,mixed> */
    private function signingKeyProjection(array $row): array
    {
        return ['organization_id' => $row['organization_id'], 'user_id' => $row['user_id'],
            'device_id' => $row['device_id'], 'signing_key_id' => $row['signing_key_id'],
            'key_generation' => (int)$row['key_generation'], 'algorithm' => $row['algorithm'],
            'public_key_base64url' => $row['public_key_base64url'],
            'minimum_unlock_epoch' => (int)$row['minimum_unlock_epoch'],
            'registry_revision' => (int)$row['registry_revision'], 'row_sha256' => $row['row_sha256']];
    }

    /** @param array<string,mixed> $state @param array<string,mixed> $row @return array<string,mixed> */
    private function signingRegistrationResult(array $state, array $row): array
    {
        // The minimum reported to a device is that device's own: its unlock epoch is counted only there.
        $projection = ['revision' => (int)$state['revision'], 'active_signing_key' => $this->signingKeyProjection($row),
            'minimum_unlock_epoch' => (int)$row['minimum_unlock_epoch']];
        $projection['snapshot_sha256'] = $this->rowHash(['signing_registration', 1, $projection]);
        return $projection;
    }

    /** @param array<string,mixed> $current @param array{deviceId:string,userId:string,organizationId:string} $actor */
    private function recordSigningKeyRevocation(array $current, array $actor, int $revision,
        int $minimumEpoch, string $now): void
    {
        $existing = $this->pdo->prepare('SELECT * FROM signing_key_revocations
            WHERE user_id = ? AND signing_key_id = ? FOR UPDATE');
        $existing->execute([$actor['userId'], $current['signing_key_id']]);
        $revoked = $existing->fetch();
        if ($revoked) {
            $this->assertRevocationRow($revoked, $actor['organizationId'], $actor['userId']);
            if ($revoked['device_id'] !== $actor['deviceId']) {
                throw new ApiException(503, 'INCOMPATIBLE_CLIENT', 'Signing key revocation device is inconsistent');
            }
            return;
        }
        $hash = $this->revocationRowHash($actor['organizationId'], $actor['userId'], $actor['deviceId'],
            (string)$current['signing_key_id'], $revision, $minimumEpoch, $now, $actor['deviceId']);
        $insert = $this->pdo->prepare('INSERT INTO signing_key_revocations
            (organization_id, user_id, device_id, signing_key_id, revocation_revision, minimum_epoch,
            revoked_at, actor_device_id, row_sha256) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)');
        $insert->execute([$actor['organizationId'], $actor['userId'], $actor['deviceId'], $current['signing_key_id'],
            $revision, $minimumEpoch, $now, $actor['deviceId'], $hash]);
    }

    /** @param array{deviceId:string,userId:string,organizationId:string,role:string,scope:string,status:string} $actor @return array<string,mixed> */
    private function revocationTarget(string $targetId, array $actor): array
    {
        $find = $this->pdo->prepare('SELECT d.device_id, d.user_id, d.revoked_at, d.self_recovery_allowed, u.organization_id FROM devices d
            JOIN users u ON u.user_id = d.user_id WHERE d.device_id = ? FOR UPDATE');
        $find->execute([$targetId]);
        $target = $find->fetch();
        if (!$target || $target['organization_id'] !== $actor['organizationId'] ||
            ($actor['role'] !== 'owner' && $target['user_id'] !== $actor['userId'])) {
            throw new ApiException(404, 'NOT_FOUND', 'Device not found');
        }
        return $target;
    }

    /** @return array<string,mixed> */
    private function revocationState(string $userId): array
    {
        $find = $this->pdo->prepare('SELECT s.*, u.organization_id AS expected_organization_id
            FROM user_revocation_state s JOIN users u ON u.user_id = s.user_id
            WHERE s.user_id = ? FOR UPDATE');
        $find->execute([$userId]);
        $state = $find->fetch();
        if (!$state) throw new ApiException(503, 'INCOMPATIBLE_CLIENT', 'Server schema is not ready');
        if ($state['organization_id'] !== $state['expected_organization_id'] || !is_string($state['row_sha256']) ||
            (int)$state['revision'] < 0 || (int)$state['revision'] > 9_007_199_254_740_991 ||
            (int)$state['minimum_epoch'] < 0 || (int)$state['minimum_epoch'] > 9_007_199_254_740_991) {
            throw new ApiException(503, 'INCOMPATIBLE_CLIENT', 'Revocation state is invalid');
        }
        $expected = $this->revocationStateRowHash((string)$state['organization_id'], $userId,
            (int)$state['revision'], (int)$state['minimum_epoch'], (string)$state['updated_at']);
        if (!hash_equals($expected, (string)$state['row_sha256'])) {
            throw new ApiException(503, 'INCOMPATIBLE_CLIENT', 'Revocation state failed integrity verification');
        }
        return $state;
    }

    /** @param array<string,mixed> $state */
    private function advanceRevocationState(string $userId, array $state, int $minimumEpoch, string $now): void
    {
        $revision = (int)$state['revision'];
        if ($revision >= 9_007_199_254_740_991) {
            throw new ApiException(503, 'INCOMPATIBLE_CLIENT', 'Revocation revision limit reached');
        }
        $hash = $this->revocationStateRowHash((string)$state['organization_id'], $userId,
            $revision + 1, $minimumEpoch, $now);
        $update = $this->pdo->prepare('UPDATE user_revocation_state
            SET revision = ?, minimum_epoch = ?, updated_at = ?, row_sha256 = ?
            WHERE user_id = ? AND revision = ? AND row_sha256 = ?');
        $update->execute([$revision + 1, $minimumEpoch, $now, $hash, $userId, $revision, $state['row_sha256']]);
        if ($update->rowCount() !== 1) {
            throw new ApiException(409, 'REVISION_CONFLICT', 'Revocation snapshot has a newer revision', $revision);
        }
    }

    /** @return array<string,mixed> */
    private function body(bool $allowEmpty = false, ?int $limit = null): array
    {
        $limit ??= $this->config->maxEnvelopeBytes * 3 + 262_144;
        $declared = $_SERVER['CONTENT_LENGTH'] ?? null;
        if (is_string($declared) && ctype_digit($declared) && (int)$declared > $limit) {
            throw new ApiException(413, 'PAYLOAD_TOO_LARGE', 'Request body exceeds the configured limit');
        }
        $raw = file_get_contents('php://input', false, null, 0, $limit + 1);
        if ($raw === false || strlen($raw) > $limit) {
            throw new ApiException(413, 'PAYLOAD_TOO_LARGE', 'Request body exceeds the configured limit');
        }
        if ($allowEmpty && $raw === '') return [];
        try {
            return Validator::object(json_decode($raw, false, 64, JSON_THROW_ON_ERROR));
        } catch (JsonException) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Request body must be valid JSON');
        }
    }

    /** @return array<string,mixed> */
    private function decodeStoredJson(string $json): array
    {
        try {
            return Validator::object(json_decode($json, false, 64, JSON_THROW_ON_ERROR));
        } catch (JsonException) {
            throw new ApiException(500, 'INVALID_REQUEST', 'Stored encrypted envelope failed integrity verification');
        }
    }

    /** @template T @param callable():T $action @return T */
    private function transaction(callable $action): mixed
    {
        $this->pdo->beginTransaction();
        try {
            $result = $action();
            $this->pdo->commit();
            return $result;
        } catch (Throwable $error) {
            if ($this->pdo->inTransaction()) $this->pdo->rollBack();
            throw $error;
        }
    }

    private function isConstraintViolation(PDOException $error): bool
    {
        return $error->getCode() === '23000';
    }

    private function applyCommonHeaders(): void
    {
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        header('X-Content-Type-Options: nosniff');
        header('Referrer-Policy: no-referrer');
        header("Content-Security-Policy: default-src 'none'");
        header('X-Robots-Tag: noindex, nofollow, noarchive');
        header('Strict-Transport-Security: max-age=31536000');
        $origin = $this->header('Origin');
        if ($origin !== null && in_array($origin, $this->config->allowedOrigins, true)) {
            header('Access-Control-Allow-Origin: ' . $origin);
            header('Vary: Origin');
        }
        header('Access-Control-Allow-Methods: GET, HEAD, POST, PUT, DELETE, OPTIONS');
        header('Access-Control-Allow-Headers: Authorization, Content-Type, If-Match');
        header('Access-Control-Expose-Headers: ETag, X-Key-Vault-Revision, X-Vault-Revision, X-Key-Vault-Updated-At, X-Key-Vault-Envelope-Hash');
        header('Access-Control-Max-Age: 600');
    }

    private function method(): string
    {
        return strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'));
    }

    private function path(): string
    {
        $path = parse_url((string)($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH);
        if (!is_string($path)) throw new ApiException(400, 'INVALID_REQUEST', 'Request path is invalid');
        if ($this->config->basePath !== '') {
            if ($path !== $this->config->basePath && !str_starts_with($path, $this->config->basePath . '/')) {
                throw new ApiException(404, 'NOT_FOUND', 'Resource not found');
            }
        }
        return $path;
    }

    private function header(string $name): ?string
    {
        $key = 'HTTP_' . strtoupper(str_replace('-', '_', $name));
        if ($name === 'Content-Type') $key = 'CONTENT_TYPE';
        $value = $_SERVER[$key] ?? null;
        return is_string($value) ? $value : null;
    }

    private function clientHash(): string
    {
        return hash('sha256', $this->clientAddress(), true);
    }

    /**
     * Counts failures only, so a valid device behind the same address is never locked out by someone else's
     * bad requests. From the 21st failure within a minute the answer is 429.
     */
    private function recordAuthenticationFailure(): void
    {
        $clientHash = $this->clientHash();
        $now = $this->now();
        $check = $this->pdo->prepare('SELECT failure_count FROM auth_failures WHERE client_hash = ? AND reset_at > ?');
        $check->execute([$clientHash, $now]);
        if ((int)$check->fetchColumn() >= 20) {
            throw new ApiException(429, 'RATE_LIMITED', 'Too many failed authentication attempts');
        }
        $this->pdo->prepare('DELETE FROM auth_failures WHERE reset_at <= ?')->execute([$now]);
        $record = $this->pdo->prepare('INSERT INTO auth_failures (client_hash, failure_count, reset_at)
            VALUES (?, 1, ?) ON DUPLICATE KEY UPDATE failure_count = failure_count + 1');
        $record->execute([$clientHash, $this->afterMinutes(1)]);
    }

    private function clientAddress(): string
    {
        $peer = (string)($_SERVER['REMOTE_ADDR'] ?? '');
        if (filter_var($peer, FILTER_VALIDATE_IP) === false) return 'unknown';
        $peer = inet_ntop(inet_pton($peer));
        if (!in_array($peer, $this->config->trustedProxyAddresses, true)) return $peer;

        $forwarded = $this->header('X-Forwarded-For');
        if ($forwarded !== null) {
            // The directly connected proxy appends the address of its client.
            $lastComma = strrpos($forwarded, ',');
            $address = trim($lastComma === false ? $forwarded : substr($forwarded, $lastComma + 1));
            if (filter_var($address, FILTER_VALIDATE_IP) !== false) return inet_ntop(inet_pton($address));
        }
        return $peer;
    }

    private function now(): string
    {
        return (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d\TH:i:s.v\Z');
    }

    private function afterMinutes(int $minutes): string
    {
        return (new DateTimeImmutable('now', new DateTimeZone('UTC')))->modify("+{$minutes} minutes")
            ->format('Y-m-d\TH:i:s.v\Z');
    }

    private function respond(?array $body, int $status = 200): void
    {
        http_response_code($status);
        if ($body !== null && $this->method() !== 'HEAD') {
            echo json_encode($body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        }
        exit;
    }
}
