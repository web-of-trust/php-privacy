<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Message;

use DateTimeInterface;
use OpenPGP\Common\{Armor, Config, Helper};
use OpenPGP\Key\AbstractKey;
use OpenPGP\Enum\{ArmorType, KeyAlgorithm, RevocationReasonTag, SignatureType};
use OpenPGP\Packet\{LiteralData, PacketList};
use OpenPGP\Type\{
    CleartextMessageInterface,
    KeyInterface,
    KeyPacketInterface,
    LiteralDataInterface,
    PacketListInterface,
    SignatureInterface,
    SignaturePacketInterface,
    UserInterface,
};

/**
 * Signature class
 *
 * Class that represents a detached OpenPGP signature.
 *
 * @package  OpenPGP
 * @category Message
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class Signature implements SignatureInterface
{
    /**
     * Clock skew, in seconds, tolerated between signer and verifier when a
     * signature is verified against the current time. A signer whose clock
     * runs a few minutes fast still produces signatures that verify at
     * once; a signature dated further ahead is not accepted.
     */
    private const CLOCK_SKEW_TOLERANCE = 1800;

    private readonly PacketListInterface $packetList;

    private array $verificationErrors = [];

    /**
     * Constructor
     *
     * @param PacketListInterface $packetList
     * @return self
     */
    public function __construct(PacketListInterface $packetList)
    {
        $this->packetList = $packetList->whereType(
            SignaturePacketInterface::class,
        );
    }

    /**
     * Read signature from armored string
     *
     * @param string $armored
     * @return self
     */
    public static function fromArmored(string $armored): self
    {
        return self::fromBytes(
            Armor::decode($armored)->assert(ArmorType::Signature)->getData(),
        );
    }

    /**
     * Read signature from binary string
     *
     * @param string $bytes
     * @return self
     */
    public static function fromBytes(string $bytes): self
    {
        return new self(PacketList::decode($bytes));
    }

    /**
     * {@inheritdoc}
     */
    public function getSigningKeyIDs(bool $toHex = false): array
    {
        return array_map(
            static fn($packet) => $packet->getIssuerKeyID($toHex),
            $this->getPackets(),
        );
    }

    /**
     * Whether the key packet carries the signature over the literal data.
     *
     * @param SignaturePacketInterface $packet
     * @param KeyPacketInterface $keyPacket
     * @param LiteralDataInterface $literalData
     * @param DateTimeInterface $time
     * @return bool
     */
    private static function carries(
        SignaturePacketInterface $packet,
        KeyPacketInterface $keyPacket,
        LiteralDataInterface $literalData,
        ?DateTimeInterface $time,
    ): bool {
        try {
            return $packet->verify(
                $keyPacket,
                match ($packet->getSignatureType()) {
                    SignatureType::Binary => $literalData->getData(),
                    SignatureType::Text => $literalData->getSignBytes(),
                    default => "",
                },
                $time,
            );
        } catch (\Throwable) {
            return false;
        }
    }

    /**
     * {@inheritdoc}
     */
    public function getVerificationErrors(): array
    {
        return $this->verificationErrors;
    }

    /**
     * {@inheritdoc}
     */
    public function verify(
        array $verificationKeys,
        LiteralDataInterface $literalData,
        ?DateTimeInterface $time = null,
    ): array {
        $verificationKeys = array_filter(
            $verificationKeys,
            static fn($key) => $key instanceof KeyInterface,
        );
        if (empty($verificationKeys)) {
            throw new \InvalidArgumentException(
                "No verification keys provided.",
            );
        }
        $verifications = [];
        foreach ($this->packetList as $packet) {
            $count = count($verifications);
            foreach ($verificationKeys as $key) {
                $keyPacket = null;
                try {
                    // A signature made while the key was valid stays
                    // valid, so the key is chosen at signing time.
                    // The signature may name more than one issuer
                    // (RFC 9580, sections 5.2.3.12 and 5.2.3.35); the key
                    // is looked up by each of them.
                    $keyIDs =
                        $packet instanceof \OpenPGP\Packet\Signature &&
                        !empty($packet->getIssuerKeyIDs())
                            ? $packet->getIssuerKeyIDs()
                            : [$packet->getIssuerKeyID()];
                    // If more than one of them names a signing key of
                    // this certificate, the one that carries the
                    // signature is taken.
                    $lastError = null;
                    foreach ($keyIDs as $keyID) {
                        try {
                            $candidate = $key
                                ->toPublic()
                                ->getSigningKeyPacket(
                                    $keyID,
                                    $packet->getCreationTime() ?? $time,
                                );
                        } catch (\Throwable $e) {
                            $lastError = $e;
                            continue;
                        }
                        $keyPacket ??= $candidate;
                        if (
                            count($keyIDs) > 1 &&
                            self::carries($packet, $candidate, $literalData, $time)
                        ) {
                            $keyPacket = $candidate;
                            break;
                        }
                    }
                    if ($keyPacket === null && $lastError !== null) {
                        throw $lastError;
                    }
                } catch (\Throwable $e) {
                    $this->verificationErrors[] = $e;
                }
                if ($keyPacket instanceof KeyPacketInterface) {
                    $isVerified = false;
                    $verificationError = "";
                    try {
                        // A signature cannot be older than the key that
                        // made it, nor dated after the time of verification.
                        self::assertCreationTime($packet, $keyPacket, $time);
                        // RFC 9580, section 5.2.3.31: after a compromise all
                        // signatures of the key are suspect; a key that was
                        // superseded or retired keeps its older signatures.
                        self::assertNotRevoked(
                            $key,
                            $packet->getCreationTime() ?? $time ?? new \DateTime(),
                            $time,
                        );
                        // An expired key is not to be used
                        // (RFC 9580, section 5.2.3.13).
                        if (
                            AbstractKey::isExpiredAt(
                                $key->toPublic()->getExpirationTime(),
                                $packet->getCreationTime() ?? $time,
                            )
                        ) {
                            throw new \RuntimeException(
                                "Verification key is expired.",
                            );
                        }
                        // The primary key must have been valid when the
                        // signature was made (RFC 9580, sections 5.2.3.18
                        // and 5.2.3.31).
                        if (
                            hash_equals(
                                $keyPacket->getKeyID(),
                                $key->toPublic()->getKeyID(),
                            )
                        ) {
                            self::assertValidAt(
                                $key,
                                $packet->getCreationTime() ??
                                    $time ??
                                    new \DateTime(),
                            );
                        }
                        // Only a binary or a text signature is made over
                        // data, and each covers its own form of the data
                        // (RFC 9580, section 5.2.1).
                        $dataToVerify = match ($packet->getSignatureType()) {
                            SignatureType::Binary => $literalData->getData(),
                            SignatureType::Text => $literalData->getSignBytes(),
                            default => throw new \RuntimeException(
                                "Signature of type {$packet->getSignatureType()->name} is not a signature over data.",
                            ),
                        };
                        $isVerified = $packet->verify(
                            $keyPacket,
                            $dataToVerify,
                            $time,
                        );
                        // RFC 9580, section 12.5: "An implementation MUST NOT
                        // sign or verify using DSA keys."
                        if (
                            !$isVerified &&
                            $keyPacket->getKeyAlgorithm() === KeyAlgorithm::Dsa &&
                            !Config::allowDsa()
                        ) {
                            throw new \RuntimeException(
                                "DSA keys cannot verify (RFC 9580, section 12.5). " .
                                    "Turn on Config::setAllowDsa() to check old DSA signatures.",
                            );
                        }
                    } catch (\Throwable $e) {
                        $this->verificationErrors[] = $e;
                        $verificationError = $e->getMessage();
                    }

                    $verifications[] = new Verification(
                        $keyPacket->getKeyID(),
                        $packet,
                        $isVerified,
                        $verificationError,
                        array_map(
                            static fn($user) => $user->getUserID(),
                            array_filter(
                                $key->getUsers(),
                                static fn($user) => !empty($user->getUserID()),
                            ),
                        ),
                    );
                }
            }
            if (count($verifications) === $count) {
                // No key could check this signature. It is reported as
                // not verified, so a caller that walks the results sees
                // every signature.
                $verifications[] = new Verification(
                    $packet->getIssuerKeyID(),
                    $packet,
                    false,
                    "No verification key found for the signature.",
                );
            }
        }
        return $verifications;
    }

    /**
     * {@inheritdoc}
     */
    public function verifyCleartext(
        array $verificationKeys,
        CleartextMessageInterface $cleartext,
        ?DateTimeInterface $time = null,
    ): array {
        return $this->verify(
            $verificationKeys,
            // The cleartext signature framework ignores trailing
            // whitespace (RFC 9580, section 7).
            LiteralData::fromText(
                Helper::removeTrailingSpaces($cleartext->getText()),
            ),
            $time,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function armor(): string
    {
        return Armor::encode(
            ArmorType::Signature,
            $this->getPacketList()->encode(),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getPacketList(): PacketListInterface
    {
        return $this->packetList;
    }

    /**
     * {@inheritdoc}
     */
    public function getPackets(): array
    {
        return $this->packetList->getPackets();
    }

    /**
     * Assert that the primary key was not revoked at a time, and that not
     * all of its user IDs were revoked then. Revocations with an expiration
     * only count while they are in force (RFC 9580, section 5.2.3.18).
     *
     * @param KeyInterface $key
     * @param DateTimeInterface $time
     * @return void
     */
    private static function assertValidAt(
        KeyInterface $key,
        DateTimeInterface $time,
    ): void {
        $key = $key->toPublic();
        $keyPacket = $key->getKeyPacket();
        $keyBytes = $keyPacket->getSignBytes();
        // A revocation counts at a time if it was made at or before that
        // time, has not expired by then, and verifies.
        $holds = static function (
            SignaturePacketInterface $signature,
            string $data,
        ) use ($keyPacket, $time): bool {
            if ($signature->isExpired($time)) {
                return false;
            }
            try {
                return $signature->verify($keyPacket, $data, $time);
            } catch (\Throwable) {
                return false;
            }
        };
        if (!empty($key->getDirectSignatures()) || empty($key->getUsers())) {
            return;
        }
        foreach ($key->getUsers() as $user) {
            $userBytes = $keyBytes . $user->getUserIDPacket()->getSignBytes();
            $revoked = false;
            foreach ($user->getRevocationCertifications() as $signature) {
                if ($holds($signature, $userBytes)) {
                    $revoked = true;
                    break;
                }
            }
            if (!$revoked && self::isBoundAt($user, $time)) {
                return;
            }
        }
        throw new \RuntimeException(
            "No user ID of the verification key was valid when the signature was made.",
        );
    }

    /**
     * Whether the user ID was bound at the given time: the latest
     * self-certification made at or before that time had not expired then
     * (RFC 9580, section 5.2.3.18). If no self-certification is that old,
     * the user ID counts as bound, as it did before.
     *
     * @param UserInterface $user
     * @param DateTimeInterface $time
     * @return bool
     */
    private static function isBoundAt(
        UserInterface $user,
        DateTimeInterface $time,
    ): bool {
        $certifications = array_filter(
            [
                ...$user->getSelfCertifications(),
                ...(method_exists($user, "getExpiredSelfCertifications")
                    ? $user->getExpiredSelfCertifications()
                    : []),
            ],
            static fn($signature) => ($signature->getCreationTime()?->getTimestamp() ?? 0) <=
                $time->getTimestamp(),
        );
        if (empty($certifications)) {
            return true;
        }
        usort(
            $certifications,
            static fn($a, $b) => $a->getCreationTime()->getTimestamp() -
                $b->getCreationTime()->getTimestamp(),
        );
        return !array_pop($certifications)->isExpired($time);
    }

    /**
     * Check the revocations of the primary key. A hard revocation (any
     * reason but superseded or retired, also no reason) that is in force rejects every signature of the key; any
     * revocation rejects the signatures made while it was in force, from
     * its creation until it expires (RFC 9580, section 5.2.3.31: a key
     * that was superseded or retired keeps its older signatures).
     *
     * @param KeyInterface $key
     * @param DateTimeInterface $signatureTime
     * @param ?DateTimeInterface $time
     * @return void
     */
    private static function assertNotRevoked(
        KeyInterface $key,
        DateTimeInterface $signatureTime,
        ?DateTimeInterface $time,
    ): void {
        $key = $key->toPublic();
        $keyPacket = $key->getKeyPacket();
        foreach ($key->getRevocationSignatures() as $signature) {
            try {
                // verified as of its own creation, so that a revocation
                // that has expired since still counts for its period
                if (
                    !$signature->verify(
                        $keyPacket,
                        $keyPacket->getSignBytes(),
                        $signature->getCreationTime(),
                    )
                ) {
                    continue;
                }
            } catch (\Throwable) {
                // Not a valid revocation by this key (RFC 9580, section 10.1.5).
                continue;
            }
            // RFC 9580, section 5.2.3.31: old signatures stay valid only
            // if the key was superseded or retired; any other code,
            // including no reason and codes not meant for a key, is hard.
            $reason = $signature->getRevocationReason()?->getData() ?? "";
            $soft = in_array(
                ord($reason[0] ?? "\x00"),
                [
                    RevocationReasonTag::KeySuperseded->value,
                    RevocationReasonTag::KeyRetired->value,
                ],
                true,
            );
            // A hard revocation counts until it expires, whatever the time
            // of verification: it is not passed over because it was made
            // after that time.
            $expiration = $signature->getExpirationTime();
            $timeOfVerification = $time ?? new \DateTime();
            if (
                !$soft &&
                !(
                    $expiration instanceof DateTimeInterface &&
                    $expiration < $timeOfVerification
                )
            ) {
                throw new \RuntimeException("Verification key is revoked.");
            }
            $revoked = $signature->getCreationTime();
            if (
                !$signature->isExpired($signatureTime) &&
                $revoked instanceof DateTimeInterface &&
                $revoked <= $signatureTime
            ) {
                throw new \RuntimeException(
                    "Verification key was revoked when the signature was made.",
                );
            }
        }
    }

    /**
     * Check the signature creation time against the signing key and the
     * time of verification.
     *
     * @param SignaturePacketInterface $signature
     * @param KeyPacketInterface $keyPacket
     * @param ?DateTimeInterface $time
     * @return void
     */
    private static function assertCreationTime(
        SignaturePacketInterface $signature,
        KeyPacketInterface $keyPacket,
        ?DateTimeInterface $time = null,
    ): void {
        $creationTime = $signature->getCreationTime();
        if (!($creationTime instanceof DateTimeInterface)) {
            return;
        }
        // Compare whole seconds: both times are stored that way.
        if (
            $creationTime->getTimestamp() <
            $keyPacket->getCreationTime()->getTimestamp()
        ) {
            throw new \RuntimeException(
                "Signature was created before its signing key.",
            );
        }
        $latest = $time instanceof DateTimeInterface
            ? $time->getTimestamp()
            : time() + self::CLOCK_SKEW_TOLERANCE;
        if ($creationTime->getTimestamp() > $latest) {
            throw new \RuntimeException(
                "Signature creation time is in the future.",
            );
        }
    }

    /**
     * {@inheritdoc}
     */
    public function __toString(): string
    {
        return $this->armor();
    }
}
