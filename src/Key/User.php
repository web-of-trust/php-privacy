<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Key;

use DateTimeInterface;
use OpenPGP\Contracts\Key\KeyInterface;
use OpenPGP\Contracts\Key\PrivateKeyInterface;
use OpenPGP\Contracts\Key\UserInterface;
use OpenPGP\Contracts\Packet\PacketListInterface;
use OpenPGP\Contracts\Packet\SignaturePacketInterface;
use OpenPGP\Contracts\Packet\UserIdPacketInterface;
use OpenPGP\Enum\RevocationReasonTag;
use OpenPGP\Packet\PacketList;
use OpenPGP\Packet\Signature;
use OpenPGP\Packet\UserId;

/**
 * OpenPGP user class.
 *
 * @package  OpenPGP
 * @category Key
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class User implements UserInterface
{
    /**
     * Revocation signature packets
     *
     * @var array
     */
    private readonly array $revocationSignatures;

    /**
     * Self certification signature packets
     *
     * @var array
     */
    private readonly array $selfCertifications;

    /**
     * Other certification signature packets
     *
     * @var array
     */
    private readonly array $otherCertifications;

    /**
     * Expired self-certifications
     *
     * @var array
     */
    private readonly array $expiredSelfCertifications;

    /**
     * Constructor
     *
     * @param KeyInterface $mainKey
     * @param UserIdPacketInterface $userIDPacket
     * @param array $revocationSignatures
     * @param array $selfCertifications
     * @param array $otherCertifications
     * @return self
     */
    public function __construct(
        private readonly KeyInterface $mainKey,
        private readonly UserIdPacketInterface $userIDPacket,
        array $revocationSignatures = [],
        array $selfCertifications = [],
        array $otherCertifications = [],
        array $expiredSelfCertifications = [],
    ) {
        $this->expiredSelfCertifications = array_values(
            array_filter(
                $expiredSelfCertifications,
                static fn($signature) => $signature instanceof
                    SignaturePacketInterface && $signature->isCertification(),
            ),
        );
        $this->revocationSignatures = array_values(
            array_filter(
                $revocationSignatures,
                static fn($signature) => $signature instanceof
                    SignaturePacketInterface && $signature->isCertRevocation(),
            ),
        );
        $this->selfCertifications = array_values(
            array_filter(
                $selfCertifications,
                static fn($signature) => $signature instanceof
                    SignaturePacketInterface && $signature->isCertification(),
            ),
        );
        $this->otherCertifications = array_values(
            array_filter(
                $otherCertifications,
                static fn($signature) => $signature instanceof
                    SignaturePacketInterface && $signature->isCertification(),
            ),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getMainKey(): KeyInterface
    {
        return $this->mainKey;
    }

    /**
     * {@inheritdoc}
     */
    public function getUserIdPacketInterface(): UserIdPacketInterface
    {
        return $this->userIDPacket;
    }

    /**
     * {@inheritdoc}
     */
    public function getRevocationCertifications(): array
    {
        return $this->revocationSignatures;
    }

    /**
     * {@inheritdoc}
     */
    public function getSelfCertifications(): array
    {
        return $this->selfCertifications;
    }

    /**
     * Self-certifications that verify but have expired. They no longer
     * bind the user ID now, but tell whether it was bound at an earlier
     * time.
     *
     * @return array
     */
    public function getExpiredSelfCertifications(): array
    {
        return $this->expiredSelfCertifications;
    }

    /**
     * {@inheritdoc}
     */
    public function getOtherCertifications(): array
    {
        return $this->otherCertifications;
    }

    /**
     * {@inheritdoc}
     */
    public function getLatestSelfCertification(): ?SignaturePacketInterface
    {
        if (!empty($this->selfCertifications)) {
            $signatures = $this->selfCertifications;
            usort($signatures, static function ($a, $b) {
                $aTime = $a->getCreationTime() ?? new \DateTime();
                $bTime = $b->getCreationTime() ?? new \DateTime();
                return $aTime->getTimestamp() - $bTime->getTimestamp();
            });
            return array_pop($signatures);
        }
        return null;
    }

    /**
     * {@inheritdoc}
     */
    public function getUserId(): string
    {
        return $this->userIDPacket instanceof UserId
            ? $this->userIDPacket->getUserId()
            : "";
    }

    /**
     * {@inheritdoc}
     */
    public function isPrimary(): bool
    {
        $selfCert = $this->getLatestSelfCertification();
        return !empty($selfCert) ? $selfCert->isPrimaryUserId() : false;
    }

    /**
     * {@inheritdoc}
     */
    public function isRevoked(
        ?KeyInterface $verifyKey = null,
        ?SignaturePacketInterface $certificate = null,
        ?DateTimeInterface $time = null,
    ): bool {
        if (!empty($this->revocationSignatures)) {
            $keyID = $certificate?->getIssuerKeyID();
            $keyPacket =
                $verifyKey?->toPublic()->getKeyPacket() ??
                $this->mainKey->toPublic()->getKeyPacket();
            foreach ($this->revocationSignatures as $signature) {
                if (
                    empty($keyID) ||
                    hash_equals($keyID, $signature->getIssuerKeyID())
                ) {
                    try {
                        if (
                            $signature->verify(
                                $keyPacket,
                                implode([
                                    $this->mainKey->getKeyPacket()->getSignBytes(),
                                    $this->userIDPacket->getSignBytes(),
                                ]),
                                $time,
                            )
                        ) {
                            return true;
                        }
                    } catch (\Throwable) {
                        // Not a valid revocation by this key (RFC 9580, section 10.1.5).
                    }
                }
            }
            return false;
        }
        return false;
    }

    /**
     * {@inheritdoc}
     */
    public function isCertified(
        ?KeyInterface $verifyKey = null,
        ?SignaturePacketInterface $certificate = null,
        ?DateTimeInterface $time = null,
    ): bool {
        $keyID = $certificate?->getIssuerKeyID();
        $keyPacket =
            $verifyKey?->toPublic()->getSigningKeyPacket() ??
            $this->mainKey->toPublic()->getSigningKeyPacket();
        foreach ($this->otherCertifications as $signature) {
            if (
                empty($keyID) ||
                hash_equals($keyID, $signature->getIssuerKeyID())
            ) {
                if (
                    $signature->verify(
                        $keyPacket,
                        implode([
                            $this->mainKey->getKeyPacket()->getSignBytes(),
                            $this->userIDPacket->getSignBytes(),
                        ]),
                        $time,
                    )
                ) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * {@inheritdoc}
     */
    public function verify(?DateTimeInterface $time = null): bool
    {
        $keyPacket = $this->mainKey->toPublic()->getSigningKeyPacket();
        foreach ($this->selfCertifications as $signature) {
            if (
                $signature->verify(
                    $keyPacket,
                    implode([
                        $this->mainKey->getKeyPacket()->getSignBytes(),
                        $this->userIDPacket->getSignBytes(),
                    ]),
                    $time,
                )
            ) {
                return true;
            }
        }
        return false;
    }

    /**
     * {@inheritdoc}
     */
    public function certifyBy(
        PrivateKeyInterface $signKey,
        ?DateTimeInterface $time = null,
    ): self {
        if (
            hash_equals(
                $signKey->getFingerprint(),
                $this->mainKey->getFingerprint(),
            )
        ) {
            throw new \RuntimeException(
                'The user\'s own key can only be used for self-certifications.',
            );
        }
        return new self(
            $this->mainKey,
            $this->userIDPacket,
            $this->revocationSignatures,
            $this->selfCertifications,
            [
                ...$this->otherCertifications,
                Signature::createCertGeneric(
                    $signKey->getSecretKeyPacket(),
                    $this->mainKey->getKeyPacket(),
                    $this->userIDPacket,
                    $time,
                ),
            ],
        );
    }

    /**
     * {@inheritdoc}
     */
    public function revokeBy(
        PrivateKeyInterface $signKey,
        string $revocationReason = "",
        ?RevocationReasonTag $reasonTag = null,
        ?DateTimeInterface $time = null,
    ): self {
        return new self(
            $this->mainKey,
            $this->userIDPacket,
            [
                Signature::createCertRevocation(
                    $signKey->getSecretKeyPacket(),
                    $this->mainKey->getKeyPacket(),
                    $this->userIDPacket,
                    $revocationReason,
                    $reasonTag,
                    $time,
                ),
                ...$this->revocationSignatures,
            ],
            $this->selfCertifications,
            $this->otherCertifications,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getPacketList(): PacketListInterface
    {
        return new PacketList([
            $this->userIDPacket,
            ...$this->revocationSignatures,
            ...$this->selfCertifications,
            ...$this->otherCertifications,
        ]);
    }

    /**
     * {@inheritdoc}
     */
    public function getPackets(): array
    {
        return $this->getPacketList()->getPackets();
    }
}
