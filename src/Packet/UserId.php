<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Packet;

use OpenPGP\Contracts\Packet\UserIdPacketInterface;
use OpenPGP\Enum\PacketTag;

/**
 * User Id packet class
 *
 * Implementation of the User Id packet (Tag 13)
 *
 * @package  OpenPGP
 * @category Packet
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class UserId extends AbstractPacket implements UserIdPacketInterface
{
    private readonly string $name;

    private readonly string $email;

    private readonly string $comment;

    /**
     * Constructor
     *
     * @param string $userId
     * @return self
     */
    public function __construct(private readonly string $userId)
    {
        parent::__construct(PacketTag::UserId);
        $this->name = $this->extractName();
        $this->email = $this->extractEmail();
        $this->comment = $this->extractComment();
    }

    /**
     * {@inheritdoc}
     */
    public static function fromBytes(string $bytes): self
    {
        return new self($bytes);
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        return $this->userId;
    }

    /**
     * {@inheritdoc}
     */
    public function getSignBytes(): string
    {
        return implode([
            "\xb4",
            pack("N", strlen($this->userId)),
            $this->userId,
        ]);
    }

    /**
     * {@inheritdoc}
     */
    public function getUserId(): string
    {
        return $this->userId;
    }

    /**
     * {@inheritdoc}
     */
    public function getName(): string
    {
        return $this->name;
    }

    /**
     * {@inheritdoc}
     */
    public function getEmail(): string
    {
        return $this->email;
    }

    /**
     * {@inheritdoc}
     */
    public function getComment(): string
    {
        return $this->comment;
    }

    private function extractName(): string
    {
        $nameChars = [];
        $chars = str_split($this->userId);
        foreach ($chars as $char) {
            if ($char === "(" || $char === "<") {
                break;
            }
            $nameChars[] = $char;
        }
        return trim(implode($nameChars));
    }

    private function extractEmail(): string
    {
        preg_match("/[\w\.-]+@[\w\.-]+\.\w{2,4}/", $this->userId, $matches);
        return $matches[0] ?? "";
    }

    private function extractComment(): string
    {
        if (
            str_contains($this->userId, "(") &&
            str_contains($this->userId, ")")
        ) {
            $start = (int) strpos($this->userId, "(") + 1;
            $end = (int) strpos($this->userId, ")");
            return substr($this->userId, $start, $end - $start);
        }
        return "";
    }
}
