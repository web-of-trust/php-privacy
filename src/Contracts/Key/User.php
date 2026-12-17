<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Contracts\Key;

use DateTimeInterface;
use OpenPGP\Contracts\Common\PacketContainer;
use OpenPGP\Contracts\Packet\Key;
use OpenPGP\Contracts\Packet\SignaturePacket;
use OpenPGP\Contracts\Packet\UserIdPacket;
use OpenPGP\Enum\RevocationReasonTag;

/**
 * OpenPGP user interface
 * that represents an user ID or attribute packet and the relevant signatures.
 *
 * @package    OpenPGP
 * @subpackage Key
 * @category   Packet
 * @author     Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
interface User extends PacketContainer
{
    /**
     * Get main key
     *
     * @return Key
     */
    function getMainKey(): Key;

    /**
     * Get user ID packet
     *
     * @return UserIdPacket
     */
    function getUserIdPacket(): UserIdPacket;

    /**
     * Get revocation signatures
     *
     * @return array
     */
    function getRevocationCertifications(): array;

    /**
     * Get self signatures
     *
     * @return array
     */
    function getSelfCertifications(): array;

    /**
     * Get other signatures
     *
     * @return array<SignaturePacket>
     */
    function getOtherCertifications(): array;

    /**
     * Get latest self certification
     *
     * @return SignaturePacket
     */
    function getLatestSelfCertification(): ?SignaturePacket;

    /**
     * Get user ID
     *
     * @return string
     */
    function getUserID(): string;

    /**
     * Return user is primary
     *
     * @return bool
     */
    function isPrimary(): bool;

    /**
     * Check if a given certificate of the user is revoked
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
     * Verify user is certified.
     * Check for existence of other signatures, revocation signatures
     * and validity of other signature.
     *
     * @param Key $verifyKey
     * @param SignaturePacket $certificate
     * @param DateTimeInterface $time
     * @return bool
     */
    function isCertified(
        ?Key $verifyKey = null,
        ?SignaturePacket $certificate = null,
        ?DateTimeInterface $time = null,
    ): bool;

    /**
     * Verify user.
     * Check for existence of self signatures, revocation signatures
     * and validity of self signature.
     *
     * @param DateTimeInterface $time
     * @return bool
     */
    function verify(?DateTimeInterface $time = null): bool;

    /**
     * Generate third-party certification over this user and its primary key.
     * Return clone user with new certification.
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
     * Revoke the user & return clone user with new revocation signature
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
