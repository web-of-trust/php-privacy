<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Key;

use DateTimeInterface;
use OpenPGP\Common\Config;
use OpenPGP\Contracts\Key\KeyGeneratorInterface;
use OpenPGP\Contracts\Key\PrivateKeyInterface;
use OpenPGP\Enum\EcAlgorithm;
use OpenPGP\Enum\KeyAlgorithm;
use OpenPGP\Enum\RsaKeySize;
use OpenPGP\Packet\PacketList;
use OpenPGP\Packet\SecretKey;
use OpenPGP\Packet\SecretSubkey;
use OpenPGP\Packet\Signature;

/**
 * OpenPGP key generator class
 *
 * @package  OpenPGP
 * @category Key
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class KeyGenerator implements KeyGeneratorInterface
{
    private KeyAlgorithm $keyAlgorithm = KeyAlgorithm::Ed25519;

    private RsaKeySize $rsaKeySize = RsaKeySize::Normal;

    private EcAlgorithm $ecAlgorithm = EcAlgorithm::Ed25519;

    private ?string $passphrase = null;

    private int $keyExpiry = 0;

    private array $userIds = [];

    private KeyAlgorithm $subkeyKeyAlgorithm = KeyAlgorithm::X25519;

    private RsaKeySize $subkeyRsaKeySize = RsaKeySize::Normal;

    private EcAlgorithm $subkeyEcAlgorithm = EcAlgorithm::Curve25519;

    private ?string $subkeyPassphrase = null;

    /**
     * {@inheritdoc}
     */
    public function generate(
        bool $signOnly = false, ?DateTimeInterface $time = null
    ): PrivateKeyInterface
    {
        if (empty($this->passphrase)) {
            throw new \InvalidArgumentException(
                "Passphrase is required for key generation.",
            );
        }
        // RFC 9580, section 10.1.1: a version 6 key may have no User ID,
        // its Direct Key signature carries the key metadata.
        // A version 4 key needs a User ID self-signature for that.
        if (
            empty($this->userIds) &&
            $this->keyAlgorithm->keyVersion() === KeyVersion::V4->value
        ) {
            throw new \InvalidArgumentException(
                "UserIds are required for version 4 key generation.",
            );
        }

        $secretKey = SecretKey::generate(
            $this->keyAlgorithm,
            $this->rsaKeySize,
            $this->ecAlgorithm,
            $time,
        );

        $v6Key = $secretKey->getVersion() === 6;
        $aead = $v6Key && Config::aeadProtect() ?
                Config::getPreferredAead() : null;
        $secretKey = $secretKey->encrypt(
            $this->passphrase,
            Config::getPreferredSymmetric(),
            $aead,
        );

        $packets = [$secretKey];
        if ($v6Key) {
            // Wrap secret key with direct key signature
            $packets[] = Signature::createDirectKeySignature(
                $secretKey,
                $this->keyExpiry,
                $time,
            );
        }

        // Wrap user id with certificate signature
        $index = 0;
        foreach ($userIds as $userId) {
            $packet = new UserId($userId);
            $packets[] = $packet;
            $packets[] = Signature::createSelfCertificate(
                $secretKey,
                $packet,
                $index === 0,
                $keyExpiry,
                $time,
            );
            $index++;
        }

        if (!$signOnly) {
            $subkeyPassphrase = empty($this->subkeyPassphrase) ?
                $this->passphrase : $this->subkeyPassphrase;
            $secretSubkey = SecretSubkey::generate(
                $this->subkeyKeyAlgorithm,
                $this->subkeyRsaKeySize,
                $this->subkeyEcAlgorithm,
                $time,
            );
            $v6Key = $secretSubkey->getVersion() === 6;
            $secretSubkey = $secretSubkey->encrypt(
                $subkeyPassphrase,
                Config::getPreferredSymmetric(),
                $v6Key ? $aead : null,
            );
            // Wrap secret subkey with binding signature
            $packets[] = $secretSubkey;
            $packets[] = Signature::createSubkeyBinding(
                $secretKey,
                $secretSubkey,
                $this->keyExpiry,
                false,
                $time,
            );
        }

        return new PrivateKey(new PacketList($packets));
    }

    /**
     * {@inheritdoc}
     */
    public function withKeyAlgorithm(KeyAlgorithm $keyAlgorithm): KeyGenerator
    {
        $this->keyAlgorithm = $keyAlgorithm;
        return $this;
    }

    /**
     * {@inheritdoc}
     */
    public function withRsaKeySize(RsaKeySize $rsaKeySize): KeyGenerator
    {
        $this->rsaKeySize = $rsaKeySize;
        return $this;
    }

    /**
     * {@inheritdoc}
     */
    public function withEcAlgorithm(EcAlgorithm $ecAlgorithm): KeyGenerator
    {
        $this->ecAlgorithm = $ecAlgorithm;
        return $this;
    }

    /**
     * {@inheritdoc}
     */
    public function withPassphrase(#[\SensitiveParameter] string $passphrase): KeyGenerator
    {
        $this->passphrase = trim($passphrase);
        return $this;
    }

    /**
     * {@inheritdoc}
     */
    public function withKeyExpiry(int $keyExpiry): KeyGenerator
    {
        $this->keyExpiry = $keyExpiry;
        return $this;
    }

    /**
     * {@inheritdoc}
     */
    public function addUserId(string $userId): KeyGenerator
    {
        $this->userIds[$userId] = $userId;
        return $this;
    }

    /**
     * {@inheritdoc}
     */
    public function withSubkeyKeyAlgorithm(KeyAlgorithm $keyAlgorithm): KeyGenerator
    {
        $this->subkeyKeyAlgorithm = $keyAlgorithm;
        return $this;
    }

    /**
     * {@inheritdoc}
     */
    public function withSubkeyRsaKeySize(RsaKeySize $rsaKeySize): KeyGenerator
    {
        $this->subkeyRsaKeySize = $rsaKeySize;
        return $this;
    }

    /**
     * {@inheritdoc}
     */
    public function withSubkeyEcAlgorithm(EcAlgorithm $ecAlgorithm): KeyGenerator
    {
        $this->subkeyEcAlgorithm = $ecAlgorithm;
        return $this;
    }

    public function withSubkeyPassphrase(#[\SensitiveParameter] string $passphrase): KeyGenerator
    {
        $this->subkeyPassphrase = trim($passphrase);
        return $this;
    }
}
