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
interface SignaturePacket extends Packet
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
     * @param KeyPacket $verifyKey
     * @param string $dataToVerify
     * @param DateTimeInterface $time
     * @return bool
     */
    function verify(
        KeyPacket $verifyKey,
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
     * @return SignatureSubpacket
     */
    function getExportableCertification(): ?SignatureSubpacket;

    /**
     * Get trust signature sub packet
     *
     * @return SignatureSubpacket
     */
    function getTrustSignature(): ?SignatureSubpacket;

    /**
     * Get regular expression sub packet
     *
     * @return SignatureSubpacket
     */
    function getRegularExpression(): ?SignatureSubpacket;

    /**
     * Get revocable sub packet
     *
     * @return SignatureSubpacket
     */
    function getRevocable(): ?SignatureSubpacket;

    /**
     * Get key expiration time sub packet
     *
     * @return SignatureSubpacket
     */
    function getKeyExpirationTime(): ?SignatureSubpacket;

    /**
     * Get preferred symmetric algorithms sub packet
     *
     * @return SignatureSubpacket
     */
    function getPreferredSymmetricAlgorithms(): ?SignatureSubpacket;

    /**
     * Get revocation key sub packet
     *
     * @return SignatureSubpacket
     */
    function getRevocationKey(): ?SignatureSubpacket;

    /**
     * Get issuer key ID sub packet
     *
     * @param bool $toHex
     * @return string
     */
    function getIssuerKeyID(bool $toHex = false): string;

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
     * @return SignatureSubpacket
     */
    function getPreferredHashAlgorithms(): ?SignatureSubpacket;

    /**
     * Get preferred Aead ciphers sub packet
     *
     * @return SignatureSubpacket
     */
    function getPreferredAeadCiphers(): ?SignatureSubpacket;

    /**
     * Get preferred compression algorithms sub packet
     *
     * @return SignatureSubpacket
     */
    function getPreferredCompressionAlgorithms(): ?SignatureSubpacket;

    /**
     * Get key server preferences sub packet
     *
     * @return SignatureSubpacket
     */
    function getKeyServerPreferences(): ?SignatureSubpacket;

    /**
     * Get preferred key server sub packet
     *
     * @return SignatureSubpacket
     */
    function getPreferredKeyServer(): ?SignatureSubpacket;

    /**
     * Return is primary user ID
     *
     * @return bool
     */
    function isPrimaryUserID(): bool;

    /**
     * Get policy URI sub packet
     *
     * @return SignatureSubpacket
     */
    function getPolicyURI(): ?SignatureSubpacket;

    /**
     * Get key flags sub packet
     *
     * @return SignatureSubpacket
     */
    function getKeyFlags(): ?SignatureSubpacket;

    /**
     * Get signer user ID sub packet
     *
     * @return SignatureSubpacket
     */
    function getSignerUserID(): ?SignatureSubpacket;

    /**
     * Get revocation reason sub packet
     *
     * @return SignatureSubpacket
     */
    function getRevocationReason(): ?SignatureSubpacket;

    /**
     * Get features sub packet
     *
     * @return SignatureSubpacket
     */
    function getFeatures(): ?SignatureSubpacket;

    /**
     * Get signature target packet
     *
     * @return SignatureSubpacket
     */
    function getSignatureTarget(): ?SignatureSubpacket;

    /**
     * Get embedded signature packet
     *
     * @return SignatureSubpacket
     */
    function getEmbeddedSignature(): ?SignatureSubpacket;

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
