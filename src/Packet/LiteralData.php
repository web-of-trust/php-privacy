<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Packet;

use DateTimeInterface;
use OpenPGP\Common\Helper;
use OpenPGP\Contracts\Packet\ForSigningInterface;
use OpenPGP\Contracts\Packet\LiteralDataInterface;
use OpenPGP\Enum\LiteralFormat as Format;
use OpenPGP\Enum\PacketTag;

/**
 * Implementation of the Literal Data Packet (Tag 11)
 *
 * See RFC 9580, section 5.9.
 *
 * A Literal Data packet contains the body of a message; data that is not to be further interpreted.
 *
 * @package  OpenPGP
 * @category Packet
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class LiteralData extends AbstractPacket implements
    ForSigningInterface,
    LiteralDataInterface
{
    private readonly DateTimeInterface $time;

    /**
     * Constructor
     *
     * @param string $data
     * @param Format $format
     * @param string $filename
     * @param DateTimeInterface $time
     * @return self
     */
    public function __construct(
        private readonly string $data,
        private readonly Format $format = Format::Utf8,
        private readonly string $filename = "",
        ?DateTimeInterface $time = null,
    ) {
        parent::__construct(PacketTag::LiteralData);
        $this->time = $time ?? (new \DateTime)->setTimestamp(time());
    }

    /**
     * {@inheritdoc}
     */
    public static function fromBytes(string $bytes): self
    {
        $offset = 0;
        $format = Format::from($bytes[$offset++]);
        $length = ord($bytes[$offset++]);
        $filename = substr($bytes, $offset, $length);

        $offset += $length;
        $time = (new \DateTime)->setTimestamp(
            Helper::bytesToLong($bytes, $offset),
        );

        $offset += 4;
        $data = substr($bytes, $offset);

        return new self($data, $format, $filename, $time);
    }

    /**
     * Build literal data packet from text
     *
     * @param string $text
     * @param Format $format
     * @param DateTimeInterface $time
     * @return self
     */
    public static function fromText(
        string $text,
        Format $format = Format::Utf8,
        ?DateTimeInterface $time = null,
    ): self {
        return new self($text, $format, "", $time);
    }

    /**
     * {@inheritdoc}
     */
    public function getFormat(): Format
    {
        return $this->format;
    }

    /**
     * {@inheritdoc}
     */
    public function getFilename(): string
    {
        return $this->filename;
    }

    /**
     * {@inheritdoc}
     */
    public function getTime(): DateTimeInterface
    {
        return $this->time;
    }

    /**
     * {@inheritdoc}
     */
    public function getData(): string
    {
        return $this->data;
    }

    /**
     * {@inheritdoc}
     */
    public function getHeader(): string
    {
        return implode([
            $this->format->value,
            chr(strlen($this->filename)),
            $this->filename,
            pack("N", $this->time->getTimestamp()),
        ]);
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        return implode([$this->getHeader(), $this->getSignBytes()]);
    }

    /**
     * {@inheritdoc}
     */
    public function getSignBytes(): string
    {
        if ($this->format === Format::Text || $this->format === Format::Utf8) {
            // A text signature is made over the data with line endings
            // converted to <CR><LF> (RFC 9580, section 5.2.1). Trailing
            // whitespace is kept; only the cleartext signature framework
            // removes it (section 7). The octets are not converted
            // otherwise: invalid UTF-8 is signed as it is, not replaced.
            return preg_replace(Helper::EOL_PATTERN, Helper::CRLF, $this->data) ??
                $this->data;
        } else {
            return $this->data;
        }
    }
}
