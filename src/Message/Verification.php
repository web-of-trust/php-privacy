<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Message;

use OpenPGP\Contracts\Packet\SignaturePacketInterface;
use OpenPGP\Contracts\Message\VerificationInterface;
use phpseclib4\Common\Functions\Strings;

/**
 * Verification class
 *
 * @package  OpenPGP
 * @category Message
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class Verification implements VerificationInterface
{
    /**
     * Constructor
     *
     * @param string $keyId
     * @param SignaturePacketInterface $signaturePacket
     * @param bool $isVerified
     * @param string $verificationError
     * @param array $userIds
     * @return self
     */
    public function __construct(
        private readonly string $keyId,
        private readonly SignaturePacketInterface $signaturePacket,
        private readonly bool $isVerified = false,
        private readonly string $verificationError = "",
        private readonly array $userIds = [],
    ) {}

    /**
     * {@inheritdoc}
     */
    public function getKeyId(bool $toHex = false): string
    {
        return $toHex ? Strings::bin2hex($this->keyId) : $this->keyId;
    }

    /**
     * {@inheritdoc}
     */
    public function getSignaturePacket(): SignaturePacketInterface
    {
        return $this->signaturePacket;
    }

    /**
     * {@inheritdoc}
     */
    public function getVerificationError(): string
    {
        return $this->verificationError;
    }

    /**
     * {@inheritdoc}
     */
    public function isVerified(): bool
    {
        return $this->isVerified;
    }

    /**
     * {@inheritdoc}
     */
    public function getUserIds(): array
    {
        return $this->userIds;
    }
}
