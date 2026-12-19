<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Message;

use DateTimeInterface;
use OpenPGP\Common\Armor;
use OpenPGP\Contracts\Message\SignatureInterface;
use OpenPGP\Contracts\Message\SignedMessageInterface;
use OpenPGP\Enum\ArmorType;
use OpenPGP\Enum\HashAlgorithm;
use OpenPGP\Packet\PacketList;

/**
 * OpenPGP signed message class
 *
 * Class that represents an OpenPGP cleartext signed message.
 * See RFC 9580, section 7.
 *
 * @package  OpenPGP
 * @category Message
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class SignedMessage extends CleartextMessage implements SignedMessageInterface
{
    /**
     * Constructor
     *
     * @param string $text
     * @param SignatureInterface $signature
     * @return self
     */
    public function __construct(
        string $text,
        private readonly SignatureInterface $signature,
    ) {
        parent::__construct($text);
    }

    /**
     * Read signed message from armored string
     *
     * @param string $armored
     * @return self
     */
    public static function fromArmored(string $armored): self
    {
        $armor = Armor::decode($armored)->assert(ArmorType::SignedMessage);
        return new self(
            $armor->getText(),
            new Signature(PacketList::decode($armor->getData())),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getSignature(): SignatureInterface
    {
        return $this->signature;
    }

    /**
     * {@inheritdoc}
     */
    public function armor(): string
    {
        return Armor::encode(
            ArmorType::SignedMessage,
            $this->signature->getPacketList()->encode(),
            $this->getText(),
            self::legacyHashHeaders($this->signature->getPackets()),
        );
    }

    /**
     * Hash armor header values for the cleartext signature framework.
     * RFC 9580, section 6.2.2.3: the "Hash" header is deprecated and
     * should only be emitted for v4 signatures using a SHA-2 algorithm,
     * which a legacy verifier may need. It is omitted for v6 signatures.
     *
     * @param array $packets
     * @return array
     */
    private static function legacyHashHeaders(array $packets): array
    {
        $sha2 = [
            HashAlgorithm::Sha224,
            HashAlgorithm::Sha256,
            HashAlgorithm::Sha384,
            HashAlgorithm::Sha512,
        ];
        return array_values(
            array_map(
                static fn($packet) => strtoupper(
                    str_replace("_", "-", $packet->getHashAlgorithm()->name),
                ),
                array_filter(
                    $packets,
                    static fn($packet) => $packet->getVersion() === 4 &&
                        in_array($packet->getHashAlgorithm(), $sha2, true),
                ),
            ),
        );
    }

    /**
     * {@inheritdoc}
     */
    public function verify(
        array $verificationKeys,
        ?DateTimeInterface $time = null,
    ): array {
        return $this->signature->verifyCleartext(
            $verificationKeys,
            $this,
            $time,
        );
    }

    /**
     * {@inheritdoc}
     */
    public function __toString(): string
    {
        return $this->armor();
    }
}
