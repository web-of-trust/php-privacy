<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Packet\Key;

use OpenPGP\Enum\{
    HashAlgorithm,
    KekSize,
    KeyAlgorithm,
    MlKemAlgorithm,
    MontgomeryCurve,
    SymmetricAlgorithm,
};
use OpenPGP\Type\{
    HasDecapsulationKeyInterface,
    HasEncapsulationKeyInterface,
    HasECPrivateKeyInterface,
    HasECPublicKeyInterface,
    PublicKeyPacketInterface,
    SecretKeyPacketInterface,
    SessionKeyCryptorInterface,
};
use ParagonIE\PQCrypto\Compat;

/**
 * Post-quantum ML-KEM session key cryptor class.
 *
 * @package  OpenPGP
 * @category Packet
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class MlKemSessionKeyCryptor implements SessionKeyCryptorInterface
{
    private const string DOM_SEP = "\x4F\x70\x65\x6E\x50\x47\x50\x43\x6F\x6D\x70\x6F\x73\x69\x74\x65\x4B\x44\x46\x76\x31";

    /**
     * Constructor
     *
     * @param string $eccCipher
     * @param string $mlKemCipher
     * @param string $wrappedKey
     * @param MontgomeryCurve $curve
     * @param SymmetricAlgorithm $symmetric - only in a v3 PKESK packet
     * @param string $symmetricOctet - the octet as read, if it is not one of
     *                                 AES-128, AES-192 or AES-256
     * @return self
     */
    public function __construct(
        private readonly string $eccCipher,
        private readonly string $mlKemCipher,
        private readonly string $wrappedKey,
        private readonly MontgomeryCurve $curve = MontgomeryCurve::Curve25519,
        private readonly ?SymmetricAlgorithm $symmetric = null,
        private readonly ?string $symmetricOctet = null,
    ) {}

    /**
     * Read encrypted session key from byte string
     *
     * In a v3 PKESK packet the symmetric algorithm octet follows the size
     * octet in plaintext (RFC 9580, sections 5.1.6 and 5.1.7). A wrapped
     * key is a multiple of 8 octets long, so the size tells whether the
     * octet is there; v3 packets written without it are still read.
     *
     * @param string $bytes
     * @param MontgomeryCurve $curve
     * @param bool $v3 - read from a v3 PKESK packet
     * @return self
     */
    public static function fromBytes(
        string $bytes,
        MontgomeryCurve $curve = MontgomeryCurve::Curve25519,
        bool $v3 = false,
    ): self {
        $offset = $curve->payloadSize();
        $eccCipher = substr($bytes, 0, $offset);

        $cipherTextSize = match ($curve) {
            MontgomeryCurve::Curve25519 => MlKemAlgorithm::MlKem768->cipherTextSize(),
            MontgomeryCurve::Curve448 => MlKemAlgorithm::MlKem1024->cipherTextSize(),
        };
        $mlKemCipher = substr($bytes, $offset, $cipherTextSize);

        $offset += $cipherTextSize;
        $size = ord($bytes[$offset++]);
        $symmetric = null;
        $symmetricOctet = null;
        if ($v3 && $size % 8 === 1) {
            // The octet is sent in plaintext and "MUST be AES-128, AES-192,
            // or AES-256" (RFC 9580, section 5.1.6). Any other value is kept
            // as read, so that the packet can still be parsed, and is
            // rejected when this packet is used to decrypt.
            $octet = $bytes[$offset++];
            $symmetric = match (SymmetricAlgorithm::tryFrom($octet)) {
                SymmetricAlgorithm::Aes128 => SymmetricAlgorithm::Aes128,
                SymmetricAlgorithm::Aes192 => SymmetricAlgorithm::Aes192,
                SymmetricAlgorithm::Aes256 => SymmetricAlgorithm::Aes256,
                default => null,
            };
            if ($symmetric === null) {
                $symmetricOctet = $octet;
            }
            $size--;
        }
        return new self(
            $eccCipher,
            $mlKemCipher,
            substr($bytes, $offset, $size),
            $curve,
            $symmetric,
            $symmetricOctet,
        );
    }

    /**
     * Produce cryptor by encrypting session key
     *
     * @param string $sessionKey
     * @param PublicKeyPacketInterface $publicKey
     * @param SymmetricAlgorithm $symmetric - only for a v3 PKESK packet
     * @return self
     */
    public static function encryptSessionKey(
        string $sessionKey,
        PublicKeyPacketInterface $publicKey,
        ?SymmetricAlgorithm $symmetric = null,
    ): self {
        $keyMaterial = $publicKey->getKeyMaterial();
        if (
            $keyMaterial instanceof HasEncapsulationKeyInterface &&
            $keyMaterial instanceof HasECPublicKeyInterface
        ) {
            $ccPublicKey = $keyMaterial->getECPublicKey();
            $curveName = $ccPublicKey->getCurve();
            $curve = constant(MontgomeryCurve::class . "::" . $curveName);
            [$eccCipher, $sharedSecret] = MontgomerySessionKeyCryptor::generateEphemeral(
                $ccPublicKey
            );
            ['sharedKey' => $mlkemKeyShare, 'ciphertext' => $mlKemCipher] = match ($curve) {
                MontgomeryCurve::Curve25519 => Compat::mlkem768_encaps(
                    $keyMaterial->getEncapsulationKey()
                ),
                MontgomeryCurve::Curve448 => Compat::mlkem1024_encaps(
                    $keyMaterial->getEncapsulationKey()
                ),
            };
            $kek = self::multiKeyCombine(
                $publicKey->getKeyAlgorithm(),
                $mlkemKeyShare,
                $sharedSecret,
                $eccCipher,
                $ccPublicKey->getEncodedCoordinates(),
            );
            $keyWrapper = new AesKeyWrapper(KekSize::High);
            return new self(
                $eccCipher,
                $mlKemCipher,
                $keyWrapper->wrap($kek, $sessionKey),
                $curve,
                $symmetric,
            );
        }
        throw new \InvalidArgumentException(
            "{$publicKey->getKeyAlgorithm()->name} is not ML-KEM encapsulation key or EC public key",
        );
    }

    /**
     * Get ecc cipher
     *
     * @return string
     */
    public function getEccCipher(): string
    {
        return $this->eccCipher;
    }

    /**
     * Get ML-KEM cipher
     *
     * @return string
     */
    public function getMlKemCipher(): string
    {
        return $this->mlKemCipher;
    }

    /**
     * Get wrapped key
     *
     * @return string
     */
    public function getWrappedKey(): string
    {
        return $this->wrappedKey;
    }

    /**
     * Get symmetric algorithm, as carried in a v3 PKESK packet
     *
     * @return SymmetricAlgorithm
     */
    public function getSymmetric(): ?SymmetricAlgorithm
    {
        return $this->symmetric;
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        if ($this->symmetricOctet !== null) {
            return implode([
                $this->eccCipher,
                $this->mlKemCipher,
                chr(strlen($this->wrappedKey) + 1),
                $this->symmetricOctet,
                $this->wrappedKey,
            ]);
        }
        if ($this->symmetric instanceof SymmetricAlgorithm) {
            return implode([
                $this->eccCipher,
                $this->mlKemCipher,
                chr(strlen($this->wrappedKey) + 1),
                $this->symmetric->value,
                $this->wrappedKey,
            ]);
        }
        return implode([
            $this->eccCipher,
            $this->mlKemCipher,
            chr(strlen($this->wrappedKey)),
            $this->wrappedKey,
        ]);
    }

    /**
     * {@inheritdoc}
     */
    public function decryptSessionKey(
        SecretKeyPacketInterface $secretKey,
    ): string {
        if ($this->symmetricOctet !== null) {
            throw new \InvalidArgumentException(
                "Symmetric algorithm {$this->symmetricOctet} in a v3 PKESK " .
                    "packet is not AES-128, AES-192 or AES-256.",
            );
        }
        return $this->decrypt($secretKey);
    }

    /**
     * Decrypt session key by using secret key packet
     *
     * @param SecretKeyPacketInterface $secretKey
     * @return string
     */
    private function decrypt(SecretKeyPacketInterface $secretKey): string
    {
        $keyMaterial = $secretKey->getKeyMaterial();
        if (
            $keyMaterial instanceof HasDecapsulationKeyInterface &&
            $keyMaterial instanceof HasECPrivateKeyInterface
        ) {
            $ecPrivatekey = $keyMaterial->getECPrivatekey();
            $curveName = $ecPrivatekey->getCurve();
            $curve = constant(MontgomeryCurve::class . "::" . $curveName);
            $eccKeyShare = MontgomerySessionKeyCryptor::computeSecret(
                $ecPrivatekey, $this->eccCipher
            );
            $mlkemKeyShare = match ($curve) {
                MontgomeryCurve::Curve25519 => Compat::mlkem768_decaps(
                    $keyMaterial->getDecapsulationKey(), $this->mlKemCipher
                ),
                MontgomeryCurve::Curve448 => Compat::mlkem1024_decaps(
                    $keyMaterial->getDecapsulationKey(), $this->mlKemCipher
                ),
            };
            $kek = self::multiKeyCombine(
                $secretKey->getKeyAlgorithm(),
                $mlkemKeyShare,
                $eccKeyShare,
                $this->eccCipher,
                $keyMaterial->getPublicKey()->getEncodedCoordinates()
            );
            $keyWrapper = new AesKeyWrapper(KekSize::High);
            return $keyWrapper->unwrap($kek, $this->wrappedKey);
        }
        throw new \InvalidArgumentException(
            "{$secretKey->getKeyAlgorithm()->name} is not ML-KEM decapsulation key or Ec private key",
        );
    }

    /**
     * KEM key combiner
     *
     * @param KeyAlgorithm $keyAlgorithm
     * @param string $mlkemKeyShare
     * @param string $ecdhKeyShare
     * @param string $ecdhCipherText
     * @param string $ecdhPublicKey
     * @return string
     */
    private static function multiKeyCombine(
        KeyAlgorithm $keyAlgorithm,
        string $mlkemKeyShare,
        string $ecdhKeyShare,
        string $ecdhCipherText,
        string $ecdhPublicKey,
    ): string
    {
        $encData = implode([
            $mlkemKeyShare,
            $ecdhKeyShare,
            $ecdhCipherText,
            $ecdhPublicKey,
            $keyAlgorithm->value,
            self::DOM_SEP,
            chr(strlen(self::DOM_SEP)),
        ]);
        return HashAlgorithm::Sha3_256->hash($encData);
    }
}
