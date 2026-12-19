<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Common;

use OpenPGP\Enum\S2kType;
use OpenPGP\Contracts\Common\S2kInterface;
use Symfony\Component\Process\ExecutableFinder;
use Symfony\Component\Process\Process;
use Symfony\Component\Process\Exception\ProcessFailedException;
use phpseclib4\Common\Functions\Strings;

/**
 * Argon2 string-to-key class
 *
 * See RFC 9580, section 3.7.
 *
 * Implementation of the Argon2 string-to-key specifier.
 * This S2K method hashes the passphrase using Argon2, as specified in RFC9106.
 * This provides memory hardness, further protecting the passphrase against brute-force attacks.
 *
 * @package  OpenPGP
 * @category Common
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class Argon2S2k implements S2kInterface
{
    use S2KTrait;

    /**
     * Argon2 salt length
     */
    public const int SALT_LENGTH = 16;

    /**
     * PHP parallelism
     */
    private const int PHP_PARALLELISM = 1;

    /**
     * argon2 command
     */
    private const string ARGON2_COMMAND = "argon2";

    /**
     * Argon2 command path
     */
    private readonly ?string $argon2Path;

    /**
     * String-to-key type
     */
    private readonly S2kType $type;

    /**
     * Constructor
     *
     * @param string $salt - Salt value
     * @param int $iteration - Number of iterations
     * @param int $parallelism - Number of parallel threads
     * @param int $memoryExponent - The exponent of the memory size
     * @return self
     */
    public function __construct(
        private readonly string $salt,
        private readonly int $iteration = 3,
        private readonly int $parallelism = 1,
        private readonly int $memoryExponent = 16,
    ) {
        $finder = new ExecutableFinder();
        $this->argon2Path = $finder->find(self::ARGON2_COMMAND);
        if (!Config::argon2Ffi() && empty($this->argon2Path)) {
            if (!function_exists("sodium_crypto_pwhash")) {
                throw new \RuntimeException(
                    "Argon2 string to key is unsupported.",
                );
            } elseif ($parallelism > self::PHP_PARALLELISM) {
                throw new \InvalidArgumentException(
                    "PHP Argon2 only support 1 parallelism.",
                );
            }
        }
        // RFC 9580, section 3.7.1.4.
        if ($iteration < 1 || $parallelism < 1) {
            throw new \InvalidArgumentException(
                "Argon2 passes and parallelism must be non-zero.",
            );
        }
        $minExponent = 3 + (int) ceil(log($parallelism, 2));
        if ($memoryExponent < $minExponent || $memoryExponent > 31) {
            throw new \InvalidArgumentException(
                "Argon2 memory exponent must be between {$minExponent} and 31.",
            );
        }
        if (strlen($salt) !== self::SALT_LENGTH) {
            throw new \InvalidArgumentException(
                "Salt size must be " . self::SALT_LENGTH . " bytes.",
            );
        }
        $this->type = S2kType::Argon2;
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        return implode([
            $this->type->value,
            $this->salt,
            chr($this->iteration),
            chr($this->parallelism),
            chr($this->memoryExponent),
        ]);
    }

    /**
     * {@inheritdoc}
     */
    public function produceKey(#[\SensitiveParameter] string $passphrase, int $length): string
    {
        if ($this->memoryExponent > Config::getMaxArgon2MemoryExponent()) {
            throw new \RuntimeException(
                "Argon2 memory exponent {$this->memoryExponent} exceeds the limit of " .
                    Config::getMaxArgon2MemoryExponent() .
                    ".",
            );
        }
        if (Config::argon2Ffi()) {
            return $this->produceKeyWithFfi($passphrase, $length);
        }
        if (empty($this->argon2Path)) {
            return sodium_crypto_pwhash(
                $length,
                $passphrase,
                $this->salt,
                $this->iteration,
                1 << $this->memoryExponent + 10,
            );
        } else {
            // A command line argument cannot carry a zero octet.
            if (str_contains($this->salt, "\0")) {
                throw new \RuntimeException(
                    "The argon2 program cannot take an Argon2 salt with a zero octet. " .
                        "Turn on Config::setArgon2Ffi() with libargon2 to use it.",
                );
            }
            $process = new Process([
                $this->argon2Path,
                $this->salt,
                "-id",
                "-r",
                "-l",
                $length,
                "-t",
                $this->iteration,
                "-p",
                $this->parallelism,
                "-m",
                $this->memoryExponent,
            ]);
            $process->setInput($passphrase);
            try {
                $process->mustRun();
                return Strings::hex2bin(trim($process->getOutput()));
            } catch (ProcessFailedException $ex) {
                throw $ex;
            }
        }
    }

    /**
     * Argon2id with libargon2 over FFI (Config::argon2Ffi()).
     *
     * @param string $passphrase
     * @param int $length
     * @return string
     */
    private function produceKeyWithFfi(
        #[\SensitiveParameter] string $passphrase,
        int $length,
    ): string {
        if (!class_exists(\FFI::class)) {
            throw new \RuntimeException(
                "Argon2 over FFI is turned on, but the FFI extension is not available.",
            );
        }
        try {
            $ffi = \FFI::cdef(
                "int argon2id_hash_raw(const uint32_t t_cost, const uint32_t m_cost, " .
                    "const uint32_t parallelism, const void *pwd, const size_t pwdlen, " .
                    "const void *salt, const size_t saltlen, void *hash, const size_t hashlen);",
                Config::getArgon2FfiLibrary(),
            );
        } catch (\Throwable) {
            throw new \RuntimeException(
                "Argon2 over FFI is turned on, but libargon2 could not be loaded.",
            );
        }
        $hash = $ffi->new("uint8_t[$length]");
        $result = $ffi->argon2id_hash_raw(
            $this->iteration,
            1 << $this->memoryExponent,
            $this->parallelism,
            $passphrase,
            strlen($passphrase),
            $this->salt,
            strlen($this->salt),
            $hash,
            $length,
        );
        if ($result !== 0) {
            throw new \RuntimeException("Argon2 over FFI failed ($result).");
        }
        return \FFI::string($hash, $length);
    }

    /**
     * Parsing function for argon2 string-to-key specifier.
     *
     * @param string $bytes - Payload of argon2 string-to-key specifier
     * @return self
     */
    public static function fromBytes(string $bytes): self
    {
        $offset = 1;
        $salt = substr($bytes, $offset, self::SALT_LENGTH);
        $offset += self::SALT_LENGTH;
        $iteration = ord($bytes[$offset++]);
        $parallelism = ord($bytes[$offset++]);
        $memoryExponent = ord($bytes[$offset]);
        return new self($salt, $iteration, $parallelism, $memoryExponent);
    }

    /**
     * Check argon2 supported.
     *
     * @return bool
     */
    public static function argon2Supported(): bool
    {
        $finder = new ExecutableFinder();
        return !empty($finder->find(self::ARGON2_COMMAND)) ||
            function_exists("sodium_crypto_pwhash");
    }
}
