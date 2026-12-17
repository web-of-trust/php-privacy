<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\Key;

use DateTimeInterface;
use OpenPGP\Contracts\Common\Armorable;
use OpenPGP\Contracts\Common\PacketContainer;
use OpenPGP\Contracts\Packet\KeyPacket;
use OpenPGP\Contracts\Packet\SignaturePacket;
use OpenPGP\Enum\KeyAlgorithm;
use OpenPGP\Enum\RevocationReasonTag;
use OpenPGP\Enum\SymmetricAlgorithm;

/**
 * Key interface
 *
 * @package    OpenPGP
 * @subpackage Key
 * @category   Packet
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface Key extends Armorable, PacketContainer
{
    /**
     * Return key packet
     *
     * @return KeyPacket
     */
    function getKeyPacket(): KeyPacket;

    /**
     * Return key as public key
     *
     * @return Key
     */
    function toPublic(): Key;

    /**
     * Return key version
     *
     * @return int
     */
    function getVersion(): int;

    /**
     * Return the expiration time of the key or null if key does not expire.
     *
     * @return DateTimeInterface
     */
    function getExpirationTime(): ?DateTimeInterface;

    /**
     * Get creation time
     *
     * @return DateTimeInterface
     */
    function getCreationTime(): ?DateTimeInterface;

    /**
     * Get key algorithm
     *
     * @return KeyAlgorithm
     */
    function getKeyAlgorithm(): KeyAlgorithm;

    /**
     * Get fingerprint
     *
     * @param bool $toHex
     * @return string
     */
    function getFingerprint(bool $toHex = false): string;

    /**
     * Get key ID
     *
     * @param bool $toHex
     * @return string
     */
    function getKeyID(bool $toHex = false): string;

    /**
     * Get key strength
     *
     * @return int
     */
    function getKeyStrength(): int;

    /**
     * Get revocation signatures
     *
     * @return array
     */
    function getRevocationSignatures(): array;

    /**
     * Get direct signatures
     *
     * @return array
     */
    function getDirectSignatures(): array;

    /**
     * Get latest direct signature
     *
     * @return SignaturePacket
     */
    function getLatestDirectSignature(): ?SignaturePacket;

    /**
     * Return last created key packet or key packet by given keyID
     * that is available for signing or verification
     *
     * @param string $keyID
     * @param DateTimeInterface $time
     * @return KeyPacket
     */
    function getSigningKeyPacket(
        string $keyID = "",
        ?DateTimeInterface $time = null,
    ): KeyPacket;

    /**
     * Return last created key packet or key packet by given keyID
     * that is available for encryption or decryption
     *
     * @param string $keyID
     * @param DateTimeInterface $time
     * @return KeyPacket
     */
    function getEncryptionKeyPacket(
        string $keyID = "",
        ?DateTimeInterface $time = null,
    ): KeyPacket;

    /**
     * Get users
     *
     * @return array
     */
    function getUsers(): array;

    /**
     * Get subkeys
     *
     * @return array
     */
    function getSubkeys(): array;

    /**
     * Return primary user
     *
     * @param DateTimeInterface $time
     * @return User
     */
    function getPrimaryUser(?DateTimeInterface $time = null): ?User;

    /**
     * Return key is private
     *
     * @return bool
     */
    function isPrivate(): bool;

    /**
     * Return preferred symmetrics
     *
     * @return array
     */
    function getPreferredSymmetrics(): array;

    /**
     * Return preferred aeads by given symmetric
     *
     * @param SymmetricAlgorithm $symmetric
     * @return array
     */
    function getPreferredAeads(SymmetricAlgorithm $symmetric): array;

    /**
     * Return AEAD supported
     *
     * @return bool
     */
    function aeadSupported(): bool;

    /**
     * The key is revoked
     *
     * @param Key $verifyKey
     * @param SignaturePacket $certificate
     * @param DateTimeInterface $time
     * @return bool
     */
    function isRevoked(
        ?Key $verifyKey = null,
        ?SignaturePacket $certificate = null,
        ?DateTimeInterface $time = null,
    ): bool;

    /**
     * The key is certified
     *
     * @param Key $verifyKey
     * @param SignaturePacket $certificate
     * @param DateTimeInterface $time
     * @return bool
     */
    function isCertified(
        ?Key$verifyKey = null,
        ?SignaturePacket $certificate = null,
        ?DateTimeInterface $time = null,
    ): bool;

    /**
     * Verify key.
     * Checks for revocation signatures, expiration time and valid self signature.
     *
     * @param string $userID
     * @param DateTimeInterface $time
     * @return bool
     */
    function verify(string $userID = "", ?DateTimeInterface $time = null): bool;

    /**
     * Certify by private key.
     *
     * @param PrivateKey $signKey
     * @param DateTimeInterface $time
     * @return self
     */
    function certifyBy(
        PrivateKey $signKey,
        ?DateTimeInterface $time = null,
    ): self;

    /**
     * Revoke by private key.
     *
     * @param PrivateKey $signKey
     * @param string $revocationReason
     * @param RevocationReasonTag $reasonTag
     * @param DateTimeInterface $time
     * @return self
     */
    function revokeBy(
        PrivateKey $signKey,
        string $revocationReason = "",
        ?RevocationReasonTag $reasonTag = null,
        ?DateTimeInterface $time = null,
    ): self;
}
