<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Packet;

use OpenPGP\Common\Helper;
use OpenPGP\Contracts\Packet\SubpacketInterface;
use OpenPGP\Enum\SignatureSubpacketType;

/**
 * Signature sub-packet class
 *
 * @package  OpenPGP
 * @category Packet
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class SignatureSubpacket implements SubpacketInterface
{
    /**
     * Constructor
     *
     * @param SignatureSubpacketType $type
     * @param string $data
     * @param bool $critical
     * @return self
     */
    public function __construct(
        private readonly SignatureSubpacketType $type,
        private readonly string $data,
        private readonly bool $critical = false,
    ) {}

    /**
     * {@inheritdoc}
     */
    public function getType(): int
    {
        return $this->type;
    }

    /**
     * {@inheritdoc}
     */
    public function getData(): string
    {
        return $this->data;
    }

    /**
     * Return sub-packet is critical
     *
     * @return bool
     */
    public function isCritical(): bool
    {
        return $this->critical;
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        return implode([
            Helper::simpleLength(strlen($this->data) + 1),
            $this->critical ? chr($this->SignatureSubpacketType->value | 0x80) : chr($this->type->value),
            $this->data,
        ]);
    }
}
