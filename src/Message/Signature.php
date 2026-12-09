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
use OpenPGP\Enum\{ArmorType, KeyAlgorithm, SignatureType};
use OpenPGP\Packet\{LiteralData, PacketList};
use OpenPGP\Type\{
    CleartextMessageInterface,
    KeyInterface,
    KeyPacketInterface,
    LiteralDataInterface,
    PacketListInterface,
    SignatureInterface,
    SignaturePacketInterface,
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
                        // A revoked key is not to be used
                        // (RFC 9580, section 5.2.3.31).
                        if ($key->toPublic()->isRevoked(time: $time)) {
                            throw new \RuntimeException(
                                "Verification key is revoked.",
                            );
                        }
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
        foreach ($key->getRevocationSignatures() as $signature) {
            if ($holds($signature, $keyBytes)) {
                throw new \RuntimeException(
                    "Verification key was revoked when the signature was made.",
                );
            }
        }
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
            if (!$revoked) {
                return;
            }
        }
        throw new \RuntimeException(
            "All user IDs of the verification key were revoked when the signature was made.",
        );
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
