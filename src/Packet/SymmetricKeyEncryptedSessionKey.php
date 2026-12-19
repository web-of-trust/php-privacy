<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Packet;

use OpenPGP\Common\Argon2S2k;
use OpenPGP\Common\Config;
use OpenPGP\Common\GenericS2k;
use OpenPGP\Common\Helper;
use OpenPGP\Contracts\Common\S2kInterface;
use OpenPGP\Contracts\SessionKey\EncryptedSessionKeyInterface;
use OpenPGP\Contracts\SessionKey\SessionKeyInterface;
use OpenPGP\Enum\AeadAlgorithm;
use OpenPGP\Enum\PacketTag;
use OpenPGP\Enum\S2kType;
use OpenPGP\Enum\SymmetricAlgorithm;
use OpenPGP\SessionKey\SessionKey

/**
 * Implementation of the Symmetric Key Encrypted Session Key packet (Tag 3)
 *
 * See RFC 9580, section 5.3.
 *
 * @package  OpenPGP
 * @category Packet
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class SymmetricKeyEncryptedSessionKeyInterface extends AbstractPacket implements
    EncryptedSessionKeyInterface
{
    private const int VERSION_4 = 4;
    private const int VERSION_5 = 5;
    private const int VERSION_6 = 6;

    /**
     * Constructor
     *
     * @param int $version
     * @param S2kInterface $s2k
     * @param SymmetricAlgorithm $symmetric
     * @param AeadAlgorithm $aead
     * @param string $iv
     * @param string $encrypted
     * @param SessionKeyInterface $sessionKey
     * @return self
     */
    public function __construct(
        private readonly int $version,
        private readonly S2kInterface $s2k,
        private readonly SymmetricAlgorithm $symmetric = SymmetricAlgorithm::Aes256,
        private readonly ?AeadAlgorithm $aead = null,
        private readonly string $iv = "",
        private readonly string $encrypted = "",
        private readonly ?SessionKeyInterface $sessionKey = null,
    ) {
        parent::__construct(PacketTag::SymmetricKeyEncryptedSessionKeyInterface);
        if (
            $version != self::VERSION_4 &&
            $version != self::VERSION_5 &&
            $version != self::VERSION_6
        ) {
            throw new \InvalidArgumentException(
                "Version $version of the SKESK packet is unsupported.",
            );
        }
        if ($version === self::VERSION_6) {
            Helper::assertSymmetric($symmetric);
        }
        if ($aead instanceof AeadAlgorithm && $version < self::VERSION_5) {
            throw new \InvalidArgumentException(
                "Using AEAD with v{$version} SKESK packet is not allowed.",
            );
        }
    }

    /**
     * {@inheritdoc}
     */
    public static function fromBytes(string $bytes): self
    {
        $offset = 0;

        // A one-octet version number.
        $version = ord($bytes[$offset++]);
        $isV6 = $version === self::VERSION_6;

        if ($isV6) {
            // A one-octet scalar octet count of the following 5 fields.
            $offset++;
        }

        // A one-octet number describing the symmetric algorithm used.
        $symmetric = SymmetricAlgorithm::from($bytes[$offset++]);

        $aead = null;
        $ivLength = 0;
        if ($version >= self::VERSION_5) {
            // A one-octet AEAD algorithm identifier.
            $aead = AeadAlgorithm::from($bytes[$offset++]);
            $ivLength = $aead->ivLength();
            if ($isV6) {
                // A one-octet scalar octet count of the following field.
                $offset++;
            }
        }

        // A string-to-key (S2k) specifier, length as defined above.
        $s2kType = S2kType::from($bytes[$offset]);
        $s2k =
            $s2kType === S2kType::Argon2
                ? Argon2S2k::fromBytes(substr($bytes, $offset))
                : GenericS2k::fromBytes(substr($bytes, $offset));
        $offset += $s2kType->dataLength();

        // A starting initialization vector of size specified by the AEAD algorithm.
        $iv = substr($bytes, $offset, $ivLength);
        $offset += $ivLength;

        return new self(
            $version,
            $s2k,
            $symmetric,
            $aead,
            $iv,
            substr($bytes, $offset),
        );
    }

    /**
     * Encrypt session key
     *
     * @param string $password
     * @param SessionKeyInterface $sessionKey
     * @param SymmetricAlgorithm $symmetric
     * @param AeadAlgorithm $aead
     * @return self
     */
    public static function encryptSessionKey(
        #[\SensitiveParameter] string $password,
        ?SessionKeyInterface $sessionKey = null,
        SymmetricAlgorithm $symmetric = SymmetricAlgorithm::Aes256,
        ?AeadAlgorithm $aead = null,
    ): self {
        $aeadProtect = $aead instanceof AeadAlgorithm;
        $version = $aeadProtect ? self::VERSION_6 : self::VERSION_4;
        $symmetric = $sessionKey?->getSymmetric() ?? $symmetric;
        Helper::assertSymmetric($symmetric);

        $s2k =
            $aeadProtect && Argon2S2k::argon2Supported()
                ? Helper::stringToKey(S2kType::Argon2)
                : Helper::stringToKey(S2kType::Iterated);

        $keySize = $symmetric->keySizeInByte();
        $key = $s2k->produceKey($password, $keySize);

        $iv = "";
        $encrypted = "";

        if ($sessionKey instanceof SessionKeyInterface) {
            if ($aeadProtect) {
                $aData = implode([
                    "\xC0" | PacketTag::SymmetricKeyEncryptedSessionKeyInterface->value,
                    chr($version),
                    $symmetric->value,
                    $aead->value,
                ]);
                $iv = random_bytes($aead->ivLength());
                $cipher = $aead->cipherEngine(
                    hash_hkdf(Config::HKDF_ALGO, $key, $keySize, $aData),
                    $symmetric,
                );
                $encrypted = $cipher->encrypt(
                    $sessionKey->getEncryptionKey(),
                    $iv,
                    $aData,
                );
            } else {
                $cipher = $symmetric->cipherEngine(Config::CIPHER_MODE);
                $cipher->disablePadding();
                $cipher->setKey($key);
                $cipher->setIV(
                    str_repeat(Helper::ZERO_CHAR, $symmetric->blockSize()),
                );
                $encrypted = $cipher->encrypt($sessionKey->toBytes());
            }
        } else {
            $sessionKey = new SessionKey($key, $symmetric);
        }

        return new self(
            $version,
            $s2k,
            $symmetric,
            $aead,
            $iv,
            $encrypted,
            $sessionKey,
        );
    }

    /**
     * Get version
     *
     * @return int
     */
    public function getVersion(): int
    {
        return $this->version;
    }

    /**
     * Get string 2 key
     *
     * @return S2kInterface
     */
    public function getS2k(): S2kInterface
    {
        return $this->s2k;
    }

    /**
     * Get symmetric algorithm
     *
     * @return SymmetricAlgorithm
     */
    public function getSymmetric(): SymmetricAlgorithm
    {
        return $this->symmetric;
    }

    /**
     * Get AEAD algorithm
     *
     * @return AeadAlgorithm
     */
    public function getAead(): ?AeadAlgorithm
    {
        return $this->aead;
    }

    /**
     * Get initialization vector
     *
     * @return string
     */
    public function getIV(): string
    {
        return $this->iv;
    }

    /**
     * Get encrypted data
     *
     * @return string
     */
    public function getEncrypted(): string
    {
        return $this->encrypted;
    }

    /**
     * {@inheritdoc}
     */
    public function getSessionKey(): ?SessionKeyInterface
    {
        return $this->sessionKey;
    }

    /**
     * Decrypt session key
     *
     * @param string $password
     * @return self
     */
    public function decrypt(#[\SensitiveParameter] string $password): self
    {
        if ($this->sessionKey instanceof SessionKeyInterface) {
            return $this;
        } else {
            // RFC 9580, section 9.5: a secret in a version 6 packet is not
            // decrypted with an S2k KDF over MD5, SHA-1 or RIPEMD-160.
            if (
                $this->version === self::VERSION_6 &&
                $this->s2k instanceof GenericS2k
            ) {
                Helper::assertHash($this->s2k->getHashAlgorithm());
            }
            $keySize = $this->symmetric->keySizeInByte();
            $key = $this->s2k->produceKey($password, $keySize);
            if (empty($this->encrypted)) {
                $sessionKey = new SessionKey($key, $this->symmetric);
            } else {
                if ($this->aead instanceof AeadAlgorithm) {
                    $aData = implode([
                        $this->getTagByte(),
                        chr($this->version),
                        $this->symmetric->value,
                        $this->aead->value,
                    ]);
                    $kek =
                        $this->version === self::VERSION_6
                            ? hash_hkdf(
                                Config::HKDF_ALGO,
                                $key,
                                $keySize,
                                $aData,
                            )
                            : $key;
                    $cipher = $this->aead->cipherEngine($kek, $this->symmetric);
                    $sessionKey = new SessionKey(
                        $cipher->decrypt(
                            $this->encrypted,
                            $this->iv,
                            $aData,
                        ),
                        $this->symmetric,
                    );
                } else {
                    $cipher = $this->symmetric->cipherEngine(
                        Config::CIPHER_MODE,
                    );
                    $cipher->disablePadding();
                    $cipher->setKey($key);
                    $cipher->setIV(
                        str_repeat(
                            Helper::ZERO_CHAR,
                            $this->symmetric->blockSize(),
                        ),
                    );
                    $decrypted = $cipher->decrypt($this->encrypted);
                    $sessionKey = new SessionKey(
                        substr($decrypted, 1),
                        SymmetricAlgorithm::from(
                            $decrypted[0],
                        ),
                    );
                }
            }
            return new self(
                $this->version,
                $this->s2k,
                $this->symmetric,
                $this->aead,
                $this->iv,
                $this->encrypted,
                $sessionKey,
            );
        }
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        return match ($this->version) {
            self::VERSION_6 => implode([
                chr($this->version),
                chr(3 + $this->s2k->getLength() + strlen($this->iv)),
                $this->symmetric->value,
                $this->aead->value,
                chr($this->s2k->getLength()),
                $this->s2k->toBytes(),
                $this->iv,
                $this->encrypted,
            ]),
            self::VERSION_5 => implode([
                chr($this->version),
                $this->symmetric->value,
                $this->aead->value,
                $this->s2k->toBytes(),
                $this->iv,
                $this->encrypted,
            ]),
            default => implode([
                chr($this->version),
                $this->symmetric->value,
                $this->s2k->toBytes(),
                $this->encrypted,
            ]),
        };
    }
}
