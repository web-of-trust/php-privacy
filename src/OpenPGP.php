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
     * @return Contracts\Key\PrivateKeyInterface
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
    ): Contracts\Key\PrivateKeyInterface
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
     * @return Contracts\Key\PrivateKeyInterface
     */
    public static function readPrivateKey(
        #[\SensitiveParameter] string $keyData, bool $armored = true
    ): Contracts\Key\PrivateKeyInterface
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
     * @return Contracts\Key\KeyInterface
     */
    public static function readPublicKey(
        string $keyData, bool $armored = true
    ): Contracts\Key\KeyInterface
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
     * @param Contracts\Key\PrivateKeyInterface $privateKey
     * @param string $passphrase
     * @param array $subkeyPassphrases
     * @param Enum\SymmetricAlgorithm $symmetric
     * @return Contracts\Key\PrivateKeyInterface
     */
    public static function encryptPrivateKey(
        Contracts\Key\PrivateKeyInterface $privateKey,
        #[\SensitiveParameter] string $passphrase,
        #[\SensitiveParameter] array $subkeyPassphrases = [],
        ?Enum\SymmetricAlgorithm $symmetric = null
    ): Contracts\Key\PrivateKeyInterface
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
     * @return Contracts\Key\PrivateKeyInterface
     */
    public static function decryptPrivateKey(
        #[\SensitiveParameter] string $keyData,
        #[\SensitiveParameter] string $passphrase,
        #[\SensitiveParameter] array $subkeyPassphrases = [],
        bool $armored = true
    ): Contracts\Key\PrivateKeyInterface
    {
        return self::readPrivateKey($keyData, $armored)->decrypt(
            $passphrase, $subkeyPassphrases
        );
    }

    /**
     * Certify an OpenPGP key by a private key.
     * Return clone of the key object with the new certification added.
     *
     * @param Contracts\Key\PrivateKeyInterface $privateKey
     * @param Contracts\Key\KeyInterface $key
     * @param DateTimeInterface $time
     * @return Contracts\Key\KeyInterface
     */
    public static function certifyKey(
        Contracts\Key\PrivateKeyInterface $privateKey,
        Contracts\Key\KeyInterface $key,
        ?DateTimeInterface $time = null
    ): Contracts\Key\KeyInterface
    {
        return $privateKey->certifyKey($key, $time);
    }

    /**
     * Revoke an OpenPGP key by a private key.
     * Return clone of the key object with the new revocation signature added.
     *
     * @param Contracts\Key\PrivateKeyInterface $privateKey
     * @param Contracts\Key\KeyInterface $key
     * @param string $revocationReason
     * @param Enum\RevocationReasonTag $reasonTag
     * @param DateTimeInterface $time
     * @return Contracts\Key\KeyInterface
     */
    public static function revokeKey(
        Contracts\Key\PrivateKeyInterface $privateKey,
        Contracts\Key\KeyInterface $key,
        string $revocationReason = "",
        ?Enum\RevocationReasonTag $reasonTag = null,
        ?DateTimeInterface $time = null
    ): Contracts\Key\KeyInterface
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
     * @return Contracts\Message\SignatureInterface
     */
    public static function readSignature(
        string $signatureData, bool $armored = true
    ): Contracts\Message\SignatureInterface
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
     * @return Contracts\Message\SignedMessageInterface
     */
    public static function readSignedMessage(
        string $messageData
    ): Contracts\Message\SignedMessageInterface
    {
        return Message\SignedMessage::fromArmored($messageData);
    }

    /**
     * Read OpenPGP encrypted message from armored/binary string.
     * Return an encrypted message object.
     *
     * @param string $messageData
     * @param bool $armored
     * @return Contracts\Message\EncryptedMessageInterface
     */
    public static function readEncryptedMessage(
        string $messageData, bool $armored = true
    ): Contracts\Message\EncryptedMessageInterface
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
     * @return Contracts\Message\LiteralMessageInterface
     */
    public static function readLiteralMessage(
        string $messageData, bool $armored = true
    ): Contracts\Message\LiteralMessageInterface
    {
        return $armored ?
            Message\LiteralMessage::fromArmored($messageData) :
            Message\LiteralMessage::fromBytes($messageData);
    }

    /**
     * Create new cleartext message object from text.
     *
     * @param string $text
     * @return Contracts\Message\CleartextMessageInterface
     */
    public static function createCleartextMessage(
        string $text
    ): Contracts\Message\CleartextMessageInterface
    {
        return new Message\CleartextMessage($text);
    }

    /**
     * Create new literal message object from literal data.
     *
     * @param string $literalData
     * @param string $filename
     * @param DateTimeInterface $time
     * @return Contracts\Message\LiteralMessageInterface
     */
    public static function createLiteralMessage(
        string $literalData,
        string $filename = "",
        ?DateTimeInterface $time = null
    ): Contracts\Message\LiteralMessageInterface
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
     * @param Contracts\Common\NotationDataInterface $notationData
     * @param DateTimeInterface $time
     * @return Contracts\Message\SignedMessageInterface
     */
    public static function signCleartext(
        string $text,
        array $signingKeys,
        array $recipients = [],
        ?Contracts\Common\NotationDataInterface $notationData = null,
        ?DateTimeInterface $time = null
    ): Contracts\Message\SignedMessageInterface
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
     * @param Contracts\Common\NotationDataInterface $notationData
     * @param DateTimeInterface $time
     * @return Contracts\Message\SignatureInterface
     */
    public static function signDetachedCleartext(
        string $text,
        array $signingKeys,
        array $recipients = [],
        ?Contracts\Common\NotationDataInterface $notationData = null,
        ?DateTimeInterface $time = null
    ): Contracts\Message\SignatureInterface
    {
        return self::createCleartextMessage($text)->signDetached(
            $signingKeys, $recipients, $notationData, $time
        );
    }

    /**
     * Sign a message & return signed literal message.
     *
     * @param Contracts\Message\LiteralMessageInterface $message
     * @param array $signingKeys
     * @param array $recipients
     * @param Contracts\Common\NotationDataInterface $notationData
     * @param DateTimeInterface $time
     * @return Contracts\Message\LiteralMessageInterface
     */
    public static function sign(
        Contracts\Message\LiteralMessageInterface $message,
        array $signingKeys,
        array $recipients = [],
        ?Contracts\Common\NotationDataInterface $notationData = null,
        ?DateTimeInterface $time = null
    ): Contracts\Message\LiteralMessageInterface
    {
        return $message->sign(
            $signingKeys, $recipients, $notationData, $time
        );
    }

    /**
     * Sign a message & return detached signature.
     *
     * @param Contracts\Message\LiteralMessageInterface $message
     * @param array $signingKeys
     * @param array $recipients
     * @param Contracts\Common\NotationDataInterface $notationData
     * @param DateTimeInterface $time
     * @return Contracts\Message\SignatureInterface
     */
    public static function signDetached(
        Contracts\Message\LiteralMessageInterface $message,
        array $signingKeys,
        array $recipients = [],
        ?Contracts\Common\NotationDataInterface $notationData = null,
        ?DateTimeInterface $time = null
    ): Contracts\Message\SignatureInterface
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
     * @param Contracts\Message\LiteralMessageInterface $message
     * @param array $encryptionKeys
     * @param array $passwords
     * @param array $signingKeys
     * @param Enum\SymmetricAlgorithm $symmetric
     * @param Enum\CompressionAlgorithm $compression
     * @param Contracts\Common\NotationDataInterface $notationData
     * @param DateTimeInterface $time
     * @return Contracts\Message\EncryptedMessageInterface
     */
    public static function encrypt(
        Contracts\Message\LiteralMessageInterface $message,
        array $encryptionKeys = [],
        #[\SensitiveParameter] array $passwords = [],
        array $signingKeys = [],
        ?Enum\SymmetricAlgorithm $symmetric = null,
        ?Enum\CompressionAlgorithm $compression = null,
        ?Contracts\Common\NotationDataInterface $notationData = null,
        ?DateTimeInterface $time = null
    ): Contracts\Message\EncryptedMessageInterface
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
                array_filter(
                    $encryptionKeys,
                    static fn ($key) => $key instanceof Contracts\Key\KeyInterface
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
     * @param Contracts\Message\EncryptedMessageInterface $message
     * @param array $decryptionKeys
     * @param array $passwords
     * @return Contracts\Message\LiteralMessageInterface
     */
    public static function decrypt(
        Contracts\Message\EncryptedMessageInterface $message,
        array $decryptionKeys = [],
        #[\SensitiveParameter] array $passwords = []
    ): Contracts\Message\LiteralMessageInterface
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
     * @return Contracts\Message\LiteralMessageInterface
     */
    public static function decryptMessage(
        string $messageData,
        array $decryptionKeys = [],
        #[\SensitiveParameter] array $passwords = [],
        bool $armored = true
    ): Contracts\Message\LiteralMessageInterface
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
     * @return Contracts\SessionKey\SessionKeyInterface
     */
    public static function generateSessionKey(
        array $encryptionKeys,
        ?Enum\SymmetricAlgorithm $symmetric = null
    ): Contracts\SessionKey\SessionKeyInterface
    {
        return Message\LiteralMessage::generateSessionKey(
            $encryptionKeys,
            $symmetric ?? Common\Config::getPreferredSymmetric()
        );
    }

    /**
     * Encrypt a session key either with public keys, passwords, or both at once.
     *
     * @param Contracts\SessionKey\SessionKeyInterface $sessionKey
     * @param array $encryptionKeys
     * @param array $passwords
     * @return Contracts\Packet\PacketListInterface
     */
    public static function encryptSessionKey(
        Contracts\SessionKey\SessionKeyInterface $sessionKey,
        array $encryptionKeys = [],
        #[\SensitiveParameter] array $passwords = []
    ): Contracts\Packet\PacketListInterface
    {
        return Message\LiteralMessage::encryptSessionKey(
            $sessionKey, $encryptionKeys, $passwords
        );
    }

    /**
     * Decrypt encrypted session keys.
     * Using private keys or passwords (not both).
     *
     * @param Contracts\Packet\PacketListInterface $packetList
     * @param array $decryptionKeys
     * @param array $passwords
     * @return Contracts\SessionKey\SessionKeyInterface
     */
    public static function decryptSessionKey(
        Contracts\Packet\PacketListInterface $packetList,
        array $decryptionKeys = [],
        #[\SensitiveParameter] array $passwords = []
    ): Contracts\SessionKey\SessionKeyInterface
    {
        return Message\EncryptedMessage::decryptSessionKey(
            $packetList, $decryptionKeys, $passwords
        );
    }
}
