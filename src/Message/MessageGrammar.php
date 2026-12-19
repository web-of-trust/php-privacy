<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Message;

use OpenPGP\Contracts\Packet\EncryptedDataPacketInterface;
use OpenPGP\Contracts\Packet\LiteralDataInterface;
use OpenPGP\Contracts\Packet\PacketListInterface;
use OpenPGP\Contracts\Packet\SignaturePacketInterface;
use OpenPGP\Contracts\SessionKey\EncryptedSessionKeyInterface;
use OpenPGP\Packet\CompressedData;
use OpenPGP\Packet\Marker;
use OpenPGP\Packet\OnePassSignature;
use OpenPGP\Packet\Padding;

/**
 * The grammar of an OpenPGP message (RFC 9580, section 10.3).
 *
 *   OpenPGP Message := Encrypted Message | Signed Message |
 *                      Compressed Message | Literal Message
 *   Compressed Message := Compressed Data Packet
 *                         (its content is an OpenPGP Message)
 *   Literal Message := Literal Data Packet
 *   Encrypted Message := [ESK Sequence] Encrypted Data
 *   Signed Message := Signature Packet, OpenPGP Message |
 *                     One-Pass Signed Message
 *   One-Pass Signed Message := One-Pass Signature Packet,
 *                              OpenPGP Message, Signature Packet
 *
 * Marker and padding packets are skipped.
 *
 * @package  OpenPGP
 * @category Message
 */
final class MessageGrammar
{
    /**
     * Assert that a packet list is exactly one OpenPGP message.
     *
     * @param PacketListInterface $packetList
     * @throws \RuntimeException
     */
    public static function assert(PacketListInterface $packetList): void
    {
        $packets = self::withoutIgnored($packetList);
        if (self::message($packets, 0) !== count($packets)) {
            throw new \RuntimeException(
                "Packets after the end of an OpenPGP message " .
                    "(RFC 9580, section 10.3).",
            );
        }
    }

    /**
     * Read one OpenPGP message from position $i, return the position
     * after it.
     */
    private static function message(array $packets, int $i): int
    {
        $packet = $packets[$i] ?? null;
        if ($packet instanceof LiteralDataInterface) {
            return $i + 1;
        }
        if ($packet instanceof CompressedData) {
            self::assert($packet->getPacketList());
            return $i + 1;
        }
        if ($packet instanceof SignaturePacketInterface) {
            return self::message($packets, $i + 1);
        }
        if ($packet instanceof OnePassSignature) {
            $i = self::message($packets, $i + 1);
            if (!(($packets[$i] ?? null) instanceof SignaturePacketInterface)) {
                throw new \RuntimeException(
                    "A one-pass signature has no signature packet " .
                        "(RFC 9580, section 10.3).",
                );
            }
            return $i + 1;
        }
        while (($packets[$i] ?? null) instanceof EncryptedSessionKeyInterface) {
            $i++;
        }
        if (($packets[$i] ?? null) instanceof EncryptedDataPacketInterface) {
            return $i + 1;
        }
        throw new \RuntimeException(
            $packet === null
                ? "An OpenPGP message is missing (RFC 9580, section 10.3)."
                : "Packet {$packet->getTag()->name} is out of place " .
                    "in an OpenPGP message (RFC 9580, section 10.3).",
        );
    }

    private static function withoutIgnored(
        PacketListInterface $packetList,
    ): array {
        return array_values(
            array_filter(
                $packetList->getPackets(),
                static fn($packet) => !(
                    $packet instanceof Marker || $packet instanceof Padding
                ),
            ),
        );
    }
}
