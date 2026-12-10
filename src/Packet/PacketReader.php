<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Packet;

use OpenPGP\Common\Helper;
use OpenPGP\Enum\PacketTag;

/**
 * Packet reader class
 *
 * @package  OpenPGP
 * @category Packet
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class PacketReader
{
    /**
     * Constructor
     *
     * @param PacketTag|null $tag null for an unknown non-critical packet type
     * @param string $data
     * @param int $length
     * @return self
     */
    public function __construct(
        private readonly ?PacketTag $tag,
        #[\SensitiveParameter] private readonly string $data = "",
        private readonly int $length = 0,
    ) {}

    /**
     * Get packet tag
     *
     * @return PacketTag|null null for an unknown non-critical packet type
     */
    public function getTag(): ?PacketTag
    {
        return $this->tag;
    }

    /**
     * Get packet data
     *
     * @return string
     */
    public function getData(): string
    {
        return $this->data;
    }

    /**
     * Get packet length
     *
     * @return int
     */
    public function getLength(): int
    {
        return $this->length;
    }

    /**
     * Read packet from byte string
     *
     * @param string $bytes
     * @param int $offset
     * @return self
     */
    public static function read(#[\SensitiveParameter] string $bytes, int $offset = 0): self
    {
        $start = $offset;
        if (
            strlen($bytes) - $offset < 2 ||
            (ord($bytes[$offset]) & 0x80) === 0
        ) {
            throw new \RuntimeException(
                "Data probably does not conform to a valid OpenPGP format.",
            );
        }

        $header = ord($bytes[$offset++]);
        $isOld = ($header & 0x40) != 0 ? false : true;
        $tagValue = $isOld ? ($header & 0x3f) >> 2 : $header & 0x3f;
        $tag = PacketTag::tryFrom(chr($tagValue));
        if ($tag === null && $tagValue < 40) {
            // RFC 9580, section 4.3: an unknown critical packet rejects the sequence.
            throw new \RuntimeException(
                "Unknown critical packet type {$tagValue}.",
            );
        }

        $data = "";
        if ($isOld) {
            switch ($header & 0x03) {
                case 0:
                    $dataLength = ord($bytes[$offset++]);
                    break;
                case 1:
                    $dataLength = Helper::bytesToShort($bytes, $offset);
                    $offset += 2;
                    break;
                case 2:
                    $dataLength = Helper::bytesToLong($bytes, $offset);
                    $offset += 4;
                    break;
                default:
                    $dataLength = strlen($bytes) - $offset;
            }
            $data = substr($bytes, $offset, $dataLength);
        } else {
            $dataLength = ord($bytes[$offset++]);
            if ($dataLength < 192) {
                $data = substr($bytes, $offset, $dataLength);
            } elseif ($dataLength < 224) {
                $dataLength =
                    ($dataLength - 192 << 8) + ord($bytes[$offset++]) + 192;
                $data = substr($bytes, $offset, $dataLength);
            } elseif ($dataLength < 255) {
                $partialLen = 1 << ($dataLength & 0x1f);
                if ($offset + $partialLen > strlen($bytes)) {
                    throw new \UnexpectedValueException(
                        "Packet is shorter than its length header says.",
                    );
                }
                if ($partialLen < AbstractPacket::PARTIAL_MIN_SIZE) {
                    // RFC 9580, section 4.2.1.4: the first partial length
                    // MUST be at least 512 octets long.
                    throw new \UnexpectedValueException(
                        "The first partial body length is shorter than 512 octets.",
                    );
                }
                $partialData = [substr($bytes, $offset, $partialLen)];
                $partialPos = $offset + $partialLen;
                while (true) {
                    if ($partialPos >= strlen($bytes)) {
                        throw new \UnexpectedValueException(
                            "Packet is shorter than its length header says.",
                        );
                    }
                    $partialLen = ord($bytes[$partialPos++]);
                    if ($partialLen < 192) {
                        $partialData[] = substr(
                            $bytes,
                            $partialPos,
                            $partialLen,
                        );
                        $partialPos += $partialLen;
                        break;
                    } elseif ($partialLen < 224) {
                        $partialLen =
                            ($partialLen - 192 << 8) +
                            ord($bytes[$partialPos++]) +
                            192;
                        $partialData[] = substr(
                            $bytes,
                            $partialPos,
                            $partialLen,
                        );
                        $partialPos += $partialLen;
                        break;
                    } elseif ($partialLen < 255) {
                        $partialLen = 1 << ($partialLen & 0x1f);
                        $partialData[] = substr(
                            $bytes,
                            $partialPos,
                            $partialLen,
                        );
                        $partialPos += $partialLen;
                    } else {
                        $partialLen = Helper::bytesToLong($bytes, $partialPos);
                        $partialPos += 4;
                        $partialData[] = substr(
                            $bytes,
                            $partialPos,
                            $partialLen,
                        );
                        $partialPos += $partialLen;
                        break;
                    }
                }
                $data = implode($partialData);
                $dataLength = $partialPos - $offset;
            } else {
                $dataLength = Helper::bytesToLong($bytes, $offset);
                $offset += 4;
                $data = substr($bytes, $offset, $dataLength);
            }
        }

        if ($offset + $dataLength > strlen($bytes)) {
            // The header promises more octets than the input holds.
            throw new \UnexpectedValueException(
                "Packet is shorter than its length header says.",
            );
        }

        return new self($tag, $data, $offset + $dataLength - $start);
    }
}
