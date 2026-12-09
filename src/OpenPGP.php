<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP;

use DateTimeInterface;

/**
 * OpenPGP class
 * Export high level API for developers.
 *
 * @package OpenPGP
 * @author  Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
final class OpenPGP
{
    /**
     * Generate a new OpenPGP key pair.
     * Support RSA, Ecc, Curve25519. Curve448, MlDsa65Ed25519, MlDsa87Ed448,
     * SlhDsaShake128s, SlhDsaShake128f & SlhDsaShake256s key types.
     * The generated primary key will have signing capabilities.
     * One subkey with encryption capabilities is also generated if `signOnly` is false.
     *
     * @param array $userIDs
     * @param string $passphrase
     * @param Enum\KeyType $type
     * @param Enum\RsaKeySize $rsaKeySize
     * @param Enum\EcAlgorithm $curve
     * @param int $keyExpiry
     * @param bool $signOnly
     * @param DateTimeInterface $time
     * @return Type\PrivateKeyInterface
     */
     public static function generateKey(
        array $userIDs,
         #[\SensitiveParameter] string $passphrase,
        Enum\KeyType $type = Enum\KeyType::Curve25519,
        Enum\RsaKeySize $rsaKeySize = Enum\RsaKeySize::Normal,
        Enum\EcAlgorithm $curve = Enum\EcAlgorithm::Secp521r1,
        int $keyExpiry = 0,
        bool $signOnly = false,
        ?DateTimeInterface $time = null
    ): Type\PrivateKeyInterface
    {
        return Key\PrivateKey::generate(
            $userIDs,
            $passphrase,
            $type,
            $rsaKeySize,
            $curve,
            $keyExpiry,
            $signOnly,
            $time
        );
    }

    /**
     * Read OpenPGP private key from armored/binary string.
     * Return a private key object.
     *
     * @param string $keyData
     * @param bool $armored
     * @return Type\PrivateKeyInterface
     */
    public static function readPrivateKey(
        #[\SensitiveParameter] string $keyData, bool $armored = true
    ): Type\PrivateKeyInterface
    {
        return $armored ?
            Key\PrivateKey::fromArmored($keyData) :
            Key\PrivateKey::fromBytes($keyData);
    }

    /**
     * Read OpenPGP public key from armored/binary string.
     * Return a public key object.
     *
     * @param string $keyData
     * @param bool $armored
     * @return Type\KeyInterface
     */
    public static function readPublicKey(
        string $keyData, bool $armored = true
    ): Type\KeyInterface
    {
        return $armored ?
            Key\PublicKey::fromArmored($keyData) :
            Key\PublicKey::fromBytes($keyData);
    }

    /**
     * Read OpenPGP public key list from armored/binary string.
     * Return array of public key objects.
     *
     * @param string $keyData
     * @param bool $armored
     * @return array
     */
    public static function readPublicKeys(
        string $keyData, bool $armored = true
    ): array
    {
        return Key\PublicKey::readPublicKeys($keyData, $armored);
    }

    /**
     * Armor multiple public key.
     *
     * @param array $keys
     * @return string
     */
    public static function armorPublicKeys(array $keys): string
    {
        return Key\PublicKey::armorPublicKeys($keys);
    }

    /**
     * Lock a private key with the given passphrase.
     * The private key must be decrypted.
     *
     * @param Type\PrivateKeyInterface $privateKey
     * @param string $passphrase
     * @param array $subkeyPassphrases
     * @param Enum\SymmetricAlgorithm $symmetric
     * @return Type\PrivateKeyInterface
     */
    public static function encryptPrivateKey(
        Type\PrivateKeyInterface $privateKey,
        #[\SensitiveParameter] string $passphrase,
        #[\SensitiveParameter] array $subkeyPassphrases = [],
        ?Enum\SymmetricAlgorithm $symmetric = null
    ): Type\PrivateKeyInterface
    {
        return $privateKey->encrypt(
            $passphrase,
            $subkeyPassphrases,
            $symmetric ?? Common\Config::getPreferredSymmetric()
        );
    }

    /**
     * Read & unlock OpenPGP private key with the given passphrase.
     *
     * @param string $keyData
     * @param string $passphrase
     * @param array $subkeyPassphrases
     * @param bool $armored
     * @return Type\PrivateKeyInterface
     */
    public static function decryptPrivateKey(
        #[\SensitiveParameter] string $keyData,
        #[\SensitiveParameter] string $passphrase,
        #[\SensitiveParameter] array $subkeyPassphrases = [],
        bool $armored = true
    ): Type\PrivateKeyInterface
    {
        return self::readPrivateKey($keyData, $armored)->decrypt(
            $passphrase, $subkeyPassphrases
        );
    }

    /**
     * Certify an OpenPGP key by a private key.
     * Return clone of the key object with the new certification added.
     *
     * @param Type\PrivateKeyInterface $privateKey
     * @param Type\KeyInterface $key
     * @param DateTimeInterface $time
     * @return Type\KeyInterface
     */
    public static function certifyKey(
        Type\PrivateKeyInterface $privateKey,
        Type\KeyInterface $key,
        ?DateTimeInterface $time = null
    ): Type\KeyInterface
    {
        return $privateKey->certifyKey($key, $time);
    }

    /**
     * Revoke an OpenPGP key by a private key.
     * Return clone of the key object with the new revocation signature added.
     *
     * @param Type\PrivateKeyInterface $privateKey
     * @param Type\KeyInterface $key
     * @param string $revocationReason
     * @param Enum\RevocationReasonTag $reasonTag
     * @param DateTimeInterface $time
     * @return Type\KeyInterface
     */
    public static function revokeKey(
        Type\PrivateKeyInterface $privateKey,
        Type\KeyInterface $key,
        string $revocationReason = "",
        ?Enum\RevocationReasonTag $reasonTag = null,
        ?DateTimeInterface $time = null
    ): Type\KeyInterface
    {
        return $privateKey->revokeKey(
            $key, $revocationReason, $reasonTag, $time
        );
    }

    /**
     * Read OpenPGP signature from armored/binary string.
     * Return a signature object.
     *
     * @param string $signatureData
     * @param bool $armored
     * @return Type\SignatureInterface
     */
    public static function readSignature(
        string $signatureData, bool $armored = true
    ): Type\SignatureInterface
    {
        return $armored ?
            Message\Signature::fromArmored($signatureData) :
            Message\Signature::fromBytes($signatureData);
    }

    /**
     * Read OpenPGP signed message from armored string.
     * Return a signed message object.
     *
     * @param string $messageData
     * @return Type\SignedMessageInterface
     */
    public static function readSignedMessage(
        string $messageData
    ): Type\SignedMessageInterface
    {
        return Message\SignedMessage::fromArmored($messageData);
    }

    /**
     * Read OpenPGP encrypted message from armored/binary string.
     * Return an encrypted message object.
     *
     * @param string $messageData
     * @param bool $armored
     * @return Type\EncryptedMessageInterface
     */
    public static function readEncryptedMessage(
        string $messageData, bool $armored = true
    ): Type\EncryptedMessageInterface
    {
        return $armored ?
            Message\EncryptedMessage::fromArmored($messageData) :
            Message\EncryptedMessage::fromBytes($messageData);
    }

    /**
     * Read OpenPGP literal message from armored/binary string.
     * Return a literal message object.
     *
     * @param string $messageData
     * @param bool $armored
     * @return Type\LiteralMessageInterface
     */
    public static function readLiteralMessage(
        string $messageData, bool $armored = true
    ): Type\LiteralMessageInterface
    {
        return $armored ?
            Message\LiteralMessage::fromArmored($messageData) :
            Message\LiteralMessage::fromBytes($messageData);
    }

    /**
     * Create new cleartext message object from text.
     *
     * @param string $text
     * @return Type\CleartextMessageInterface
     */
    public static function createCleartextMessage(
        string $text
    ): Type\CleartextMessageInterface
    {
        return new Message\CleartextMessage($text);
    }

    /**
     * Create new literal message object from literal data.
     *
     * @param string $literalData
     * @param string $filename
     * @param DateTimeInterface $time
     * @return Type\LiteralMessageInterface
     */
    public static function createLiteralMessage(
        string $literalData,
        string $filename = "",
        ?DateTimeInterface $time = null
    ): Type\LiteralMessageInterface
    {
        return Message\LiteralMessage::fromLiteralData(
            $literalData, $filename, $time
        );
    }

    /**
     * Sign a cleartext message.
     * Return a signed message object.
     *
     * @param string $text
     * @param array $signingKeys
     * @param array $recipients
     * @param Type\NotationDataInterface $notationData
     * @param DateTimeInterface $time
     * @return Type\SignedMessageInterface
     */
    public static function signCleartext(
        string $text,
        array $signingKeys,
        array $recipients = [],
        ?Type\NotationDataInterface $notationData = null,
        ?DateTimeInterface $time = null
    ): Type\SignedMessageInterface
    {
        return self::createCleartextMessage($text)->sign(
            $signingKeys, $recipients, $notationData, $time
        );
    }

    /**
     * Sign a cleartext message & return detached signature.
     *
     * @param string $text
     * @param array $signingKeys
     * @param array $recipients
     * @param Type\NotationDataInterface $notationData
     * @param DateTimeInterface $time
     * @return Type\SignatureInterface
     */
    public static function signDetachedCleartext(
        string $text,
        array $signingKeys,
        array $recipients = [],
        ?Type\NotationDataInterface $notationData = null,
        ?DateTimeInterface $time = null
    ): Type\SignatureInterface
    {
        return self::createCleartextMessage($text)->signDetached(
            $signingKeys, $recipients, $notationData, $time
        );
    }

    /**
     * Sign a message & return signed literal message.
     *
     * @param Type\LiteralMessageInterface $message
     * @param array $signingKeys
     * @param array $recipients
     * @param Type\NotationDataInterface $notationData
     * @param DateTimeInterface $time
     * @return Type\LiteralMessageInterface
     */
    public static function sign(
        Type\LiteralMessageInterface $message,
        array $signingKeys,
        array $recipients = [],
        ?Type\NotationDataInterface $notationData = null,
        ?DateTimeInterface $time = null
    ): Type\LiteralMessageInterface
    {
        return $message->sign(
            $signingKeys, $recipients, $notationData, $time
        );
    }

    /**
     * Sign a message & return detached signature.
     *
     * @param Type\LiteralMessageInterface $message
     * @param array $signingKeys
     * @param array $recipients
     * @param Type\NotationDataInterface $notationData
     * @param DateTimeInterface $time
     * @return Type\SignatureInterface
     */
    public static function signDetached(
        Type\LiteralMessageInterface $message,
        array $signingKeys,
        array $recipients = [],
        ?Type\NotationDataInterface $notationData = null,
        ?DateTimeInterface $time = null
    ): Type\SignatureInterface
    {
        return $message->signDetached(
            $signingKeys, $recipients, $notationData, $time
        );
    }

    /**
     * Verify signatures of cleartext signed message.
     * Return verification array.
     *
     * @param string $messageData
     * @param array $verificationKeys
     * @param DateTimeInterface $time
     * @return array
     */
    public static function verify(
        string $messageData,
        array $verificationKeys,
        ?DateTimeInterface $time = null
    ): array
    {
        return self::readSignedMessage(
            $messageData
        )->verify($verificationKeys, $time);
    }

    /**
     * Verify detached signatures of cleartext message.
     * Return verification array.
     *
     * @param string $text
     * @param string $signature
     * @param array $verificationKeys
     * @param bool $armored
     * @param DateTimeInterface $time
     * @return array
     */
    public static function verifyDetached(
        string $text,
        string $signature,
        array $verificationKeys,
        bool $armored = true,
        ?DateTimeInterface $time = null
    ): array
    {
        return self::createCleartextMessage($text)->verifyDetached(
            $verificationKeys,
            self::readSignature($signature, $armored),
            $time
        );
    }

    /**
     * Encrypt a message using public keys, passwords or both at once.
     * At least one of `encryptionKeys`, `passwords`must be specified.
     * If signing keys are specified, those will be used to sign the message.
     *
     * @param Type\LiteralMessageInterface $message
     * @param array $encryptionKeys
     * @param array $passwords
     * @param array $signingKeys
     * @param Enum\SymmetricAlgorithm $symmetric
     * @param Enum\CompressionAlgorithm $compression
     * @param Type\NotationDataInterface $notationData
     * @param DateTimeInterface $time
     * @return Type\EncryptedMessageInterface
     */
    public static function encrypt(
        Type\LiteralMessageInterface $message,
        array $encryptionKeys = [],
        #[\SensitiveParameter] array $passwords = [],
        array $signingKeys = [],
        ?Enum\SymmetricAlgorithm $symmetric = null,
        ?Enum\CompressionAlgorithm $compression = null,
        ?Type\NotationDataInterface $notationData = null,
        ?DateTimeInterface $time = null
    ): Type\EncryptedMessageInterface
    {
        return empty($signingKeys) ?
            $message->compress(
                $compression ?? Common\Config::getPreferredCompression()
            )->encrypt(
                $encryptionKeys,
                $passwords,
                $symmetric ?? Common\Config::getPreferredSymmetric()
            ) :
            $message->sign(
                $signingKeys,
                array_map(
                    static fn ($key) => $key->getKeyPacket(),
                    array_filter(
                        $encryptionKeys,
                        static fn ($key) => $key instanceof Type\KeyInterface
                    )
                ),
                $notationData,
                $time
            )->compress(
                $compression ?? Common\Config::getPreferredCompression()
            )->encrypt(
                $encryptionKeys,
                $passwords,
                $symmetric ?? Common\Config::getPreferredSymmetric()
            );
    }

    /**
     * Decrypt a message with the user's private keys, or passwords.
     * One of `decryptionKeys` or `passwords` must be specified.
     *
     * @param Type\EncryptedMessageInterface $message
     * @param array $decryptionKeys
     * @param array $passwords
     * @return Type\LiteralMessageInterface
     */
    public static function decrypt(
        Type\EncryptedMessageInterface $message,
        array $decryptionKeys = [],
        #[\SensitiveParameter] array $passwords = []
    ): Type\LiteralMessageInterface
    {
        return $message->decrypt($decryptionKeys, $passwords);
    }

    /**
     * Decrypt a armored/binary encrypted string with
     * the user's private keys, or passwords.
     * One of `decryptionKeys` or `passwords` must be specified.
     *
     * @param string $messageData
     * @param array $decryptionKeys
     * @param array $passwords
     * @param bool $armored
     * @return Type\LiteralMessageInterface
     */
    public static function decryptMessage(
        string $messageData,
        array $decryptionKeys = [],
        #[\SensitiveParameter] array $passwords = [],
        bool $armored = true
    ): Type\LiteralMessageInterface
    {
        return self::decrypt(
            self::readEncryptedMessage($messageData, $armored),
            $decryptionKeys,
            $passwords
        );
    }

    /**
     * Generate a new session key object.
     * Taking the algorithm preferences of the passed encryption keys, if any.
     *
     * @param array $encryptionKeys
     * @param Enum\SymmetricAlgorithm $symmetric
     * @return Type\SessionKeyInterface
     */
    public static function generateSessionKey(
        array $encryptionKeys,
        ?Enum\SymmetricAlgorithm $symmetric = null
    ): Type\SessionKeyInterface
    {
        return Message\LiteralMessage::generateSessionKey(
            $encryptionKeys,
            $symmetric ?? Common\Config::getPreferredSymmetric()
        );
    }

    /**
     * Encrypt a session key either with public keys, passwords, or both at once.
     *
     * @param Type\SessionKeyInterface $sessionKey
     * @param array $encryptionKeys
     * @param array $passwords
     * @return Type\PacketListInterface
     */
    public static function encryptSessionKey(
        Type\SessionKeyInterface $sessionKey,
        array $encryptionKeys = [],
        #[\SensitiveParameter] array $passwords = []
    ): Type\PacketListInterface
    {
        return Message\LiteralMessage::encryptSessionKey(
            $sessionKey, $encryptionKeys, $passwords
        );
    }

    /**
     * Decrypt encrypted session keys.
     * Using private keys or passwords (not both).
     *
     * @param Type\PacketListInterface $packetList
     * @param array $decryptionKeys
     * @param array $passwords
     * @return Type\SessionKeyInterface
     */
    public static function decryptSessionKey(
        Type\PacketListInterface $packetList,
        array $decryptionKeys = [],
        #[\SensitiveParameter] array $passwords = []
    ): Type\SessionKeyInterface
    {
        return Message\EncryptedMessage::decryptSessionKey(
            $packetList, $decryptionKeys, $passwords
        );
    }
}
