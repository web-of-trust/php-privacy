<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Common;

use OpenPGP\Enum\AeadAlgorithm;
use OpenPGP\Enum\CompressionAlgorithm;
use OpenPGP\Enum\EncryptionKeySelection;
use OpenPGP\Enum\HashAlgorithm;
use OpenPGP\Enum\PresetRFC;
use OpenPGP\Enum\SymmetricAlgorithm;

/**
 * Config class
 *
 * @package  OpenPGP
 * @category Common
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
final class Config
{
    const string VERSION = "PHP Privacy v3";
    const string COMMENT = "The PHP OpenPGP library";

    const string CIPHER_MODE = "cfb";
    const string HKDF_ALGO = "sha256";

    const bool AEAD_SUPPORTED = true;
    const int AEAD_CHUNK_SIZE_MIN = 10;
    const int AEAD_CHUNK_SIZE_MAX = 16;

    private static HashAlgorithm $preferredHash = HashAlgorithm::Sha256;

    private static SymmetricAlgorithm $preferredSymmetric = SymmetricAlgorithm::Aes256;

    private static CompressionAlgorithm $preferredCompression = CompressionAlgorithm::Uncompressed;

    private static AeadAlgorithm $preferredAead = AeadAlgorithm::Ocb;

    private static PresetRFC $presetRFC = PresetRFC::RFC4880;

    private static int $s2kItCount = 224;

    private static int $argon2Iteration = 3;

    private static int $argon2Parallelism = 4;

    private static int $argon2MemoryExponent = 16;

    private static int $maxArgon2MemoryExponent = 21;

    private static int $aeadChunkSize = 12;

    private static bool $aeadProtect = false;

    private static EncryptionKeySelection $encryptionKeySelection = EncryptionKeySelection::Newest;

    private static bool $allowUnauthenticated = false;

    private static bool $allowV3PkeskWithV2Seipd = false;

    private static bool $showVersion = true;

    private static bool $showComment = false;

    private static bool $checksumRequired = true;

    private static bool $argon2Ffi = false;

    private static string $argon2FfiLibrary = "libargon2.so.1";

    private static bool $checkMessageGrammar = true;

    private static bool $allowDsa = false;

    private static int $maxDecompressedSize = 67108864;

    private static int $maxCompressionNesting = 8;

    private static array $rejectedCompressions = [];

    /**
     * Get preferred hash algorithm.
     *
     * @return HashAlgorithm
     */
    public static function getPreferredHash(): HashAlgorithm
    {
        return self::$preferredHash;
    }

    /**
     * Set preferred hash algorithm.
     *
     * @param HashAlgorithm $hash
     */
    public static function setPreferredHash(HashAlgorithm $hash): void
    {
        Helper::assertHash($hash);
        self::$preferredHash = $hash;
    }

    /**
     * Get preferred symmetric algorithm.
     *
     * @return SymmetricAlgorithm
     */
    public static function getPreferredSymmetric(): SymmetricAlgorithm
    {
        return self::$preferredSymmetric;
    }

    /**
     * Set preferred symmetric algorithm.
     *
     * @param SymmetricAlgorithm $symmetric
     */
    public static function setPreferredSymmetric(
        SymmetricAlgorithm $symmetric,
    ): void {
        Helper::assertSymmetric($symmetric);
        self::$preferredSymmetric = $symmetric;
    }

    /**
     * Get preferred compression algorithm.
     *
     * @return CompressionAlgorithm
     */
    public static function getPreferredCompression(): CompressionAlgorithm
    {
        return self::$preferredCompression;
    }

    /**
     * Set preferred compression algorithm.
     *
     * @param CompressionAlgorithm $compression
     */
    public static function setPreferredCompression(
        CompressionAlgorithm $compression,
    ): void {
        self::$preferredCompression = $compression;
    }

    /**
     * Get preferred AEAD algorithm.
     *
     * @return AeadAlgorithm
     */
    public static function getPreferredAead(): AeadAlgorithm
    {
        return self::$preferredAead;
    }

    /**
     * Set preferred AEAD algorithm.
     *
     * @param AeadAlgorithm $algo
     */
    public static function setPreferredAead(AeadAlgorithm $algo): void
    {
        self::$preferredAead = $algo;
    }

    /**
     * Get preset RFC.
     *
     * @return PresetRFC
     */
    public static function presetRFC(): PresetRFC
    {
        return self::$presetRFC;
    }

    /**
     * Preset RFC4880.
     */
    public static function presetRFC4880(): void
    {
        self::$presetRFC = PresetRFC::RFC4880;
    }

    /**
     * Preset RFC9580.
     */
    public static function presetRFC9580(): void
    {
        self::$presetRFC = PresetRFC::RFC9580;
    }

    /**
     * Get S2K iteration count byte.
     *
     * @return int
     */
    public static function getS2kItCount(): int
    {
        return self::$s2kItCount;
    }

    /**
     * Set S2K iteration count byte.
     *
     * @param int $s2kItCount
     */
    public static function setS2kItCount(int $s2kItCount): void
    {
        self::$s2kItCount = $s2kItCount;
    }

    /**
     * Get Argon2 iteration count.
     *
     * @return int
     */
    public static function getArgon2Iteration(): int
    {
        return self::$argon2Iteration;
    }

    /**
     * Set Argon2 iteration count.
     *
     * @param int $argon2Iteration
     */
    public static function setArgon2Iteration(int $argon2Iteration): void
    {
        self::$argon2Iteration = $argon2Iteration;
    }

    /**
     * Get Argon2 parallelismt.
     *
     * @return int
     */
    public static function getArgon2Parallelism(): int
    {
        return self::$argon2Parallelism;
    }

    /**
     * Set Argon2 parallelismt.
     *
     * @param int $argon2Parallelism
     */
    public static function setArgon2Parallelism(int $argon2Parallelism): void
    {
        self::$argon2Parallelism = $argon2Parallelism;
    }

    /**
     * Get Argon2 memory exponent.
     *
     * @return int
     */
    public static function getArgon2MemoryExponent(): int
    {
        return self::$argon2MemoryExponent;
    }

    /**
     * Set Argon2 memory exponent.
     *
     * @param int $argon2MemoryExponent
     */
    public static function setArgon2MemoryExponent(
        int $argon2MemoryExponent,
    ): void {
        self::$argon2MemoryExponent = $argon2MemoryExponent;
    }

    /**
     * Get the largest Argon2 memory exponent that is used to derive a key.
     *
     * @return int
     */
    public static function getMaxArgon2MemoryExponent(): int
    {
        return self::$maxArgon2MemoryExponent;
    }

    /**
     * Set the largest Argon2 memory exponent that is used to derive a key.
     * A string-to-key that asks for more memory is refused.
     *
     * @param int $maxArgon2MemoryExponent
     */
    public static function setMaxArgon2MemoryExponent(
        int $maxArgon2MemoryExponent,
    ): void {
        if ($maxArgon2MemoryExponent < 3 || $maxArgon2MemoryExponent > 31) {
            throw new \InvalidArgumentException(
                "Max Argon2 memory exponent must be between 3 and 31.",
            );
        }
        self::$maxArgon2MemoryExponent = $maxArgon2MemoryExponent;
    }

    /**
     * Whether Argon2 is computed with libargon2 over FFI.
     * Off by default. When it is on and FFI or the library is not available,
     * an exception is thrown; there is no silent fallback.
     *
     * @return bool
     */
    public static function argon2Ffi(): bool
    {
        return self::$argon2Ffi;
    }

    /**
     * Set whether Argon2 is computed with libargon2 over FFI.
     * This needs the FFI extension (ffi.enable in php.ini) and libargon2.
     *
     * @param bool $argon2Ffi
     */
    public static function setArgon2Ffi(bool $argon2Ffi): void
    {
        self::$argon2Ffi = $argon2Ffi;
    }

    /**
     * Get the libargon2 library that FFI loads.
     *
     * @return string
     */
    public static function getArgon2FfiLibrary(): string
    {
        return self::$argon2FfiLibrary;
    }

    /**
     * Set the libargon2 library that FFI loads, a file name or a path.
     * It is meant to come from the configuration of the operator, never from
     * input.
     *
     * @param string $library
     */
    public static function setArgon2FfiLibrary(string $library): void
    {
        self::$argon2FfiLibrary = $library;
    }

    /**
     * Get Chunk Size Byte for Authenticated Encryption with Additional Data (AEAD) mode.
     *
     * @return int
     */
    public static function getAeadChunkSize(): int
    {
        return min(
            max(self::$aeadChunkSize, self::AEAD_CHUNK_SIZE_MIN),
            self::AEAD_CHUNK_SIZE_MAX,
        );
    }

    /**
     * Set Chunk Size Byte for Authenticated Encryption
     * with Additional Data (AEAD) mode.
     *
     * @param int $aeadChunkSize
     */
    public static function setAeadChunkSize(int $aeadChunkSize): void
    {
        self::$aeadChunkSize = min(
            max($aeadChunkSize, self::AEAD_CHUNK_SIZE_MIN),
            self::AEAD_CHUNK_SIZE_MAX,
        );
    }

    /**
     * Get AEAD protection.
     * Use Authenticated Encryption with Additional Data (AEAD)
     * protection for symmetric encryption.
     *
     * @return bool
     */
    public static function aeadProtect(): bool
    {
        return self::$aeadProtect;
    }

    /**
     * Set AEAD protection.
     *
     * @param bool $protect
     */
    public static function setAeadProtect(bool $protect): void
    {
        self::$aeadProtect = $protect;
    }

    /**
     * Get which encryption keys of a recipient are used.
     *
     * @return EncryptionKeySelection
     */
    public static function getEncryptionKeySelection(): EncryptionKeySelection
    {
        return self::$encryptionKeySelection;
    }

    /**
     * Set which encryption keys of a recipient are used.
     *
     * @param EncryptionKeySelection $selection
     */
    public static function setEncryptionKeySelection(
        EncryptionKeySelection $selection,
    ): void {
        self::$encryptionKeySelection = $selection;
    }

    /**
     * Get allow decryption of messages without integrity protection.
     *
     * @return bool
     */
    public static function allowUnauthenticated(): bool
    {
        return self::$allowUnauthenticated;
    }

    /**
     * Set allow decryption of messages without integrity protection.
     *
     * @param bool $allow
     */
    public static function setAllowUnauthenticated(bool $allow): void
    {
        self::$allowUnauthenticated = $allow;
    }

    /**
     * Get allow a version 3 PKESK with a version 2 SEIPD packet.
     *
     * @return bool
     */
    public static function allowV3PkeskWithV2Seipd(): bool
    {
        return self::$allowV3PkeskWithV2Seipd;
    }

    /**
     * Set allow a version 3 PKESK with a version 2 SEIPD packet.
     * RFC 9580 pairs a version 2 SEIPD packet with a version 6 PKESK only,
     * but php-privacy 2.1.0 to 2.2.14 wrote a version 3 PKESK with it by
     * default (2.0.5 with AEAD protection on). Turn this on to decrypt
     * such messages. Off by default.
     *
     * @param bool $allow
     */
    public static function setAllowV3PkeskWithV2Seipd(bool $allow): void
    {
        self::$allowV3PkeskWithV2Seipd = $allow;
    }

    /**
     * Whether to include version header in armored messages.
     *
     * @return bool
     */
    public static function showVersion(): bool
    {
        return self::$showVersion;
    }

    /**
     * Set show version.
     *
     * @param bool $showVersion
     */
    public static function setShowVersion(bool $showVersion): void
    {
        self::$showVersion = $showVersion;
    }

    /**
     * Whether to include comment header in armored messages.
     *
     * @return bool
     */
    public static function showComment(): bool
    {
        return self::$showComment;
    }

    /**
     * Set show comment.
     *
     * @param bool $showComment
     */
    public static function setShowComment(bool $showComment): void
    {
        self::$showComment = $showComment;
    }

    /**
     * Whether the CRC-24 checksum line is written into armored output.
     * On by default, since some readers, for example GnuPG 2.4.4, do not
     * read armored data without the line when the encoded data ends without
     * padding (RFC 9580, section 6.1 allows the line for interoperability).
     * This setting only controls writing; up to 2.2.19 it also made reading
     * stricter. Armored input is never rejected because of the checksum line
     * (RFC 9580, section 6.1), and the line is never written for version 6
     * keys, for signatures that are all version 6, or for an encrypted
     * message that ends with a v2 SEIPD packet.
     * The name is kept for compatibility; a future major version may rename
     * or split this setting.
     *
     * @return bool
     */
    public static function checksumRequired(): bool
    {
        return self::$checksumRequired;
    }

    /**
     * Set whether the CRC-24 checksum line is written into armored output.
     * This setting only controls writing; armored input is never rejected
     * because of the checksum line (RFC 9580, section 6.1). The name is kept
     * for compatibility; a future major version may rename or split this
     * setting.
     *
     * @param bool $checksumRequired
     */
    public static function setChecksumRequired(bool $checksumRequired): void
    {
        self::$checksumRequired = $checksumRequired;
    }

    /**
     * Whether messages are checked against the grammar of RFC 9580,
     * section 10.3, when they are read, and the content of an encrypted
     * message when it is decrypted.
     *
     * @return bool
     */
    public static function checkMessageGrammar(): bool
    {
        return self::$checkMessageGrammar;
    }

    /**
     * Whether DSA keys may sign and verify. RFC 9580, section 12.5: "An
     * implementation MUST NOT sign or verify using DSA keys." Turn it on
     * only to read old signatures that must still be checked.
     *
     * @return bool
     */
    public static function allowDsa(): bool
    {
        return self::$allowDsa;
    }

    /**
     * Set whether DSA keys may sign and verify.
     *
     * @param bool $allowDsa
     * @return void
     */
    public static function setAllowDsa(bool $allowDsa): void
    {
        self::$allowDsa = $allowDsa;
    }

    /**
     * Set check message grammar.
     *
     * @param bool $checkMessageGrammar
     */
    public static function setCheckMessageGrammar(
        bool $checkMessageGrammar,
    ): void {
        self::$checkMessageGrammar = $checkMessageGrammar;
    }

    /**
     * Get the largest number of octets that decompressing
     * compressed data packets may produce, nested packets included.
     *
     * @return int
     */
    public static function getMaxDecompressedSize(): int
    {
        return self::$maxDecompressedSize;
    }

    /**
     * Set the largest number of octets that decompressing
     * compressed data packets may produce, nested packets included.
     *
     * @param int $maxDecompressedSize
     */
    public static function setMaxDecompressedSize(
        int $maxDecompressedSize,
    ): void {
        if ($maxDecompressedSize < 1) {
            throw new \InvalidArgumentException(
                "Max decompressed size must be greater than 0.",
            );
        }
        self::$maxDecompressedSize = $maxDecompressedSize;
    }

    /**
     * Get the largest number of compressed data packets
     * that may be nested in each other.
     *
     * @return int
     */
    public static function getMaxCompressionNesting(): int
    {
        return self::$maxCompressionNesting;
    }

    /**
     * Set the largest number of compressed data packets
     * that may be nested in each other.
     *
     * @param int $maxCompressionNesting
     */
    public static function setMaxCompressionNesting(
        int $maxCompressionNesting,
    ): void {
        if ($maxCompressionNesting < 1) {
            throw new \InvalidArgumentException(
                "Max compression nesting must be greater than 0.",
            );
        }
        self::$maxCompressionNesting = $maxCompressionNesting;
    }

    /**
     * Get the compression algorithms that are rejected
     * when compressed data is read.
     *
     * @return array<CompressionAlgorithm>
     */
    public static function getRejectedCompressions(): array
    {
        return self::$rejectedCompressions;
    }

    /**
     * Set the compression algorithms that are rejected
     * when compressed data is read. By default none is rejected.
     *
     * @param array<CompressionAlgorithm> $compressions
     */
    public static function setRejectedCompressions(array $compressions): void
    {
        foreach ($compressions as $compression) {
            if (!($compression instanceof CompressionAlgorithm)) {
                throw new \InvalidArgumentException(
                    "Rejected compressions must be compression algorithms.",
                );
            }
        }
        self::$rejectedCompressions = array_values($compressions);
    }
}
