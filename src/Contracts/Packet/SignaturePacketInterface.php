<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\Packet;

use DateTimeInterface;
use OpenPGP\Enum\HashAlgorithm;
use OpenPGP\Enum\KeyAlgorithm;
use OpenPGP\Enum\SignatureType;

/**
 * Signature packet interface
 *
 * @package    OpenPGP
 * @subpackage Contracts
 * @category   Packet
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface SignaturePacketInterface extends PacketInterface
{
    /**
     * Get version
     *
     * @return int
     */
    function getVersion(): int;

    /**
     * Get signature type
     *
     * @return SignatureType
     */
    function getSignatureType(): SignatureType;

    /**
     * Get key algorithm
     *
     * @return KeyAlgorithm
     */
    function getKeyAlgorithm(): KeyAlgorithm;

    /**
     * Get hash algorithm
     *
     * @return HashAlgorithm
     */
    function getHashAlgorithm(): HashAlgorithm;

    /**
     * Get hashed subpackets
     *
     * @return array
     */
    function getHashedSubpackets(): array;

    /**
     * Get unhashed subpackets
     *
     * @return array
     */
    function getUnhashedSubpackets(): array;

    /**
     * Get signature data
     *
     * @return string
     */
    function getSignatureData(): string;

    /**
     * Get signed hash value
     *
     * @return string
     */
    function getSignedHashValue(): string;

    /**
     * Get salt value
     *
     * @param bool $toHex
     * @return string
     */
    function getSalt(bool $toHex = false): string;

    /**
     * Get signature
     *
     * @param bool $toHex
     * @return string
     */
    function getSignature(bool $toHex = false): string;

    /**
     * Verify signature expiration date
     * Use the given date for verification instead of the current time
     *
     * @param DateTimeInterface $time
     * @return bool
     */
    function isExpired(?DateTimeInterface $time = null): bool;

    /**
     * Verify the signature packet.
     *
     * @param KeyPacketInterface $verifyKey
     * @param string $dataToVerify
     * @param DateTimeInterface $time
     * @return bool
     */
    function verify(
        KeyPacketInterface $verifyKey,
        string $dataToVerify,
        ?DateTimeInterface $time = null,
    ): bool;

    /**
     * Get signature creation time
     *
     * @return DateTimeInterface
     */
    function getCreationTime(): ?DateTimeInterface;

    /**
     * Get signature expiration time
     *
     * @return DateTimeInterface
     */
    function getExpirationTime(): ?DateTimeInterface;

    /**
     * Get exportable certification sub packet
     *
     * @return SignatureSubpacketInterface
     */
    function getExportableCertification(): ?SignatureSubpacketInterface;

    /**
     * Get trust signature sub packet
     *
     * @return SignatureSubpacketInterface
     */
    function getTrustSignature(): ?SignatureSubpacketInterface;

    /**
     * Get regular expression sub packet
     *
     * @return SignatureSubpacketInterface
     */
    function getRegularExpression(): ?SignatureSubpacketInterface;

    /**
     * Get revocable sub packet
     *
     * @return SignatureSubpacketInterface
     */
    function getRevocable(): ?SignatureSubpacketInterface;

    /**
     * Get key expiration time sub packet
     *
     * @return SignatureSubpacketInterface
     */
    function getKeyExpirationTime(): ?SignatureSubpacketInterface;

    /**
     * Get preferred symmetric algorithms sub packet
     *
     * @return SignatureSubpacketInterface
     */
    function getPreferredSymmetricAlgorithms(): ?SignatureSubpacketInterface;

    /**
     * Get revocation key sub packet
     *
     * @return SignatureSubpacketInterface
     */
    function getRevocationKey(): ?SignatureSubpacketInterface;

    /**
     * Get issuer key Id sub packet
     *
     * @param bool $toHex
     * @return string
     */
    function getIssuerKeyId(bool $toHex = false): string;

    /**
     * Get issuer key fingerprint sub packet
     *
     * @param bool $toHex
     * @return string
     */
    function getIssuerFingerprint(bool $toHex = false): string;

    /**
     * Get notation data sub packets
     *
     * @return array
     */
    function getNotations(): array;

    /**
     * Get preferred hash algorithms sub packet
     *
     * @return SignatureSubpacketInterface
     */
    function getPreferredHashAlgorithms(): ?SignatureSubpacketInterface;

    /**
     * Get preferred Aead ciphers sub packet
     *
     * @return SignatureSubpacketInterface
     */
    function getPreferredAeadCiphers(): ?SignatureSubpacketInterface;

    /**
     * Get preferred compression algorithms sub packet
     *
     * @return SignatureSubpacketInterface
     */
    function getPreferredCompressionAlgorithms(): ?SignatureSubpacketInterface;

    /**
     * Get key server preferences sub packet
     *
     * @return SignatureSubpacketInterface
     */
    function getKeyServerPreferences(): ?SignatureSubpacketInterface;

    /**
     * Get preferred key server sub packet
     *
     * @return SignatureSubpacketInterface
     */
    function getPreferredKeyServer(): ?SignatureSubpacketInterface;

    /**
     * Return is primary user ID
     *
     * @return bool
     */
    function isPrimaryUserId(): bool;

    /**
     * Get policy URI sub packet
     *
     * @return SignatureSubpacketInterface
     */
    function getPolicyUri(): ?SignatureSubpacketInterface;

    /**
     * Get key flags sub packet
     *
     * @return SignatureSubpacketInterface
     */
    function getKeyFlags(): ?SignatureSubpacketInterface;

    /**
     * Get signer user ID sub packet
     *
     * @return SignatureSubpacketInterface
     */
    function getSignerUserId(): ?SignatureSubpacketInterface;

    /**
     * Get revocation reason sub packet
     *
     * @return SignatureSubpacketInterface
     */
    function getRevocationReason(): ?SignatureSubpacketInterface;

    /**
     * Get features sub packet
     *
     * @return SignatureSubpacketInterface
     */
    function getFeatures(): ?SignatureSubpacketInterface;

    /**
     * Get signature target packet
     *
     * @return SignatureSubpacketInterface
     */
    function getSignatureTarget(): ?SignatureSubpacketInterface;

    /**
     * Get embedded signature packet
     *
     * @return SignatureSubpacketInterface
     */
    function getEmbeddedSignature(): ?SignatureSubpacketInterface;

    /**
     * Get intended recipient fingerprints sub packets
     *
     * @return array
     */
    function getIntendedRecipients(): array;

    /**
     * Return is certification
     *
     * @return bool
     */
    function isCertification(): bool;

    /**
     * Return is revocation certification
     *
     * @return bool
     */
    function isCertRevocation(): bool;

    /**
     * Return is direct key
     *
     * @return bool
     */
    function isDirectKey(): bool;

    /**
     * Return is key revocation
     *
     * @return bool
     */
    function isKeyRevocation(): bool;

    /**
     * Return is subkey binding
     *
     * @return bool
     */
    function isSubkeyBinding(): bool;

    /**
     * Return is subkey revocation
     *
     * @return bool
     */
    function isSubkeyRevocation(): bool;
}
