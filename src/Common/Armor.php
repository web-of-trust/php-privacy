<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Common;

use OpenPGP\Enum\ArmorType;
use OpenPGP\Enum\PacketTag;
use OpenPGP\Packet\PacketReader;
use phpseclib4\Common\Functions\Strings;

/**
 * Armor class
 *
 * Class that represents an OpenPGP Base64 Conversions.
 * See RFC 9580, section 6.
 *
 * @package  OpenPGP
 * @category Common
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
final class Armor
{
    private const string MESSAGE_BEGIN = "-----BEGIN PGP MESSAGE-----\n";
    private const string SIGNED_MESSAGE_BEGIN = "-----BEGIN PGP SIGNED MESSAGE-----\n";
    private const string MESSAGE_END = "-----END PGP MESSAGE-----\n";

    private const string PUBLIC_KEY_BLOCK_BEGIN = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n";
    private const string PUBLIC_KEY_BLOCK_END = "-----END PGP PUBLIC KEY BLOCK-----\n";

    private const string PRIVATE_KEY_BLOCK_BEGIN = "-----BEGIN PGP PRIVATE KEY BLOCK-----\n";
    private const string PRIVATE_KEY_BLOCK_END = "-----END PGP PRIVATE KEY BLOCK-----\n";

    private const string SIGNATURE_BEGIN = "-----BEGIN PGP SIGNATURE-----\n";
    private const string SIGNATURE_END = "-----END PGP SIGNATURE-----\n";

    private const string EMPTY_PATTERN = '/(^[\r\n]*|[\r\n]+)[\s\t]*[\r\n]+/';
    private const string HEADER_PATTERN = '/^([^\s:]|[^\s:][^:]*[^\s:]): .*$/';
    private const string SPLIT_PATTERN = '/^-----[^-]+-----$/';

    private const int CHUNK_SIZE = 76;

    /**
     * Constructor
     *
     * @param ArmorType $type
     * @param array $headers
     * @param string $data
     * @param string $text
     * @return self
     */
    public function __construct(
        private ArmorType $type,
        private array $headers = [],
        private string $data = "",
        private string $text = "",
    ) {}

    /**
     * Get armor type
     *
     * @return ArmorType
     */
    public function getType(): ArmorType
    {
        return $this->type;
    }

    /**
     * Get armor headers
     *
     * @return array
     */
    public function getHeaders(): array
    {
        return $this->headers;
    }

    /**
     * Get armor data
     *
     * @return string
     */
    public function getData(): string
    {
        return $this->data;
    }

    /**
     * Get armor text
     *
     * @return string
     */
    public function getText(): string
    {
        return $this->text;
    }

    /**
     * Assert armor type
     *
     * @param ArmorType $type
     * @return self
     */
    public function assert(ArmorType $type): self
    {
        if ($this->type !== $type) {
            throw new \UnexpectedValueException(
                "Armored text not of {$type->name} type.",
            );
        }
        return $this;
    }

    /**
     * Dearmor an OpenPGP armored message.
     * Return the encoded bytes; the checksum line is not checked
     *
     * @param string $armoredText
     * @return self
     */
    public static function decode(string $armoredText): self
    {
        $type = null;
        // Armor headers stand only between the armor header line and the
        // first empty line (RFC 9580, sections 6.2 and 7.1). In a cleartext
        // signed message everything after that empty line, up to the
        // signature, is the signed text, even a line of the form "Key: value".
        $inHeaders = false;
        $inText = false;
        $textDone = false;

        $headers = [];
        $textLines = [];
        $dataLines = [];

        $lines = explode(Helper::EOL, $armoredText);
        // Text before the armor header line is not part of the armor.
        foreach ($lines as $index => $line) {
            if (preg_match(ArmorType::BEGIN_PATTERN, rtrim($line, Helper::SPACES))) {
                $lines = array_slice($lines, $index);
                break;
            }
        }
        foreach ($lines as $line) {
            if ($inText) {
                if (preg_match(self::SPLIT_PATTERN, rtrim($line, Helper::SPACES))) {
                    // The armor header line of the signature ends the text.
                    $inText = false;
                    $textDone = true;
                    $inHeaders = true;
                } else {
                    // Reverse the dash-escaping before trailing spaces are
                    // removed (RFC 9580, section 7.2): an escaped empty line
                    // "- " is an empty line of the text, not a "-".
                    $textLines[] = rtrim(
                        self::undoDashEscape(rtrim($line, "\r")),
                        Helper::SPACES,
                    );
                }
                continue;
            }
            // A header line is matched before its trailing spaces are
            // removed: "Version: " is a header with an empty value
            // (RFC 9580, section 6.2.2), not the start of the data.
            $received = rtrim($line, "\r");
            /// Remove trailing spaces
            $line = rtrim($line, Helper::SPACES);
            if ($type === null && preg_match(self::SPLIT_PATTERN, $line)) {
                $type = ArmorType::fromBegin($line);
                $inHeaders = true;
                continue;
            }
            if ($inHeaders) {
                if (preg_match(self::HEADER_PATTERN, $received)) {
                    // RFC 9580, section 7.1: between the cleartext header
                    // line and the first empty line, the only armor header
                    // permitted is Hash. A message with any other header
                    // there must not be validated.
                    if (
                        $type === ArmorType::SignedMessage &&
                        !$textDone &&
                        !str_starts_with($line, "Hash: ")
                    ) {
                        throw new \UnexpectedValueException(
                            "Only the Hash armor header is permitted in a cleartext signed message.",
                        );
                    }
                    $headers[] = $line;
                    continue;
                }
                $inHeaders = false;
                if (
                    !$textDone &&
                    $type === ArmorType::SignedMessage
                ) {
                    // The empty line ends the headers; the text follows.
                    $inText = true;
                    if (!preg_match(self::EMPTY_PATTERN, $line) && $line !== "") {
                        $textLines[] = self::undoDashEscape($line);
                    }
                    continue;
                }
            }
            if (preg_match(self::SPLIT_PATTERN, $line)) {
                continue;
            }
            if ($line === "" || preg_match(self::EMPTY_PATTERN, $line)) {
                continue;
            }
            // The checksum line is skipped.
            if (strpos($line, "=") !== 0) {
                $dataLines[] = $line;
            }
        }

        // RFC 9580, section 6.1: a reader must not reject armored data
        // because the checksum line is present, missing, malformed or wrong.
        $data = Strings::base64_decode(implode($dataLines));

        return new self(
            $type ?? ArmorType::Message,
            $headers,
            $data,
            implode(Helper::CRLF, $textLines),
        );
    }

    /**
     * Reverse the dash-escaping of one line of cleartext signed text.
     *
     * @param string $line
     * @return string
     */
    private static function undoDashEscape(string $line): string
    {
        return str_starts_with($line, "- ") ? substr($line, 2) : $line;
    }

    /**
     * Armor an OpenPGP binary packet block
     *
     * @param ArmorType $type
     * @param string $data
     * @param string $text
     * @param array $hashAlgos
     * @param string $customComment
     * @return string
     */
    public static function encode(
        ArmorType $type,
        string $data,
        string $text = "",
        array $hashAlgos = [],
        string $customComment = "",
    ): string {
        $checksum = self::writeChecksum($type, $data)
            ? "=" . self::crc24Checksum($data) . Helper::EOL
            : "";
        $result = match ($type) {
            ArmorType::SignedMessage => [
                self::SIGNED_MESSAGE_BEGIN,
                !empty($hashAlgos)
                    ? implode(
                            Helper::EOL,
                            array_map(
                                static fn($hash) => "Hash: $hash",
                                $hashAlgos,
                            ),
                        ) .
                        Helper::EOL .
                        Helper::EOL
                    : Helper::EOL,
                preg_replace("/^-/m", "- -", $text) . Helper::EOL, // Dash-escape text
                self::SIGNATURE_BEGIN,
                self::addHeader($customComment) . Helper::EOL,
                chunk_split(
                    Strings::base64_encode($data),
                    self::CHUNK_SIZE,
                    Helper::EOL,
                ),
                $checksum,
                self::SIGNATURE_END,
            ],
            ArmorType::Message => [
                self::MESSAGE_BEGIN,
                self::addHeader($customComment) . Helper::EOL,
                chunk_split(
                    Strings::base64_encode($data),
                    self::CHUNK_SIZE,
                    Helper::EOL,
                ),
                $checksum,
                self::MESSAGE_END,
            ],
            ArmorType::PublicKey => [
                self::PUBLIC_KEY_BLOCK_BEGIN,
                self::addHeader($customComment) . Helper::EOL,
                chunk_split(
                    Strings::base64_encode($data),
                    self::CHUNK_SIZE,
                    Helper::EOL,
                ),
                $checksum,
                self::PUBLIC_KEY_BLOCK_END,
            ],
            ArmorType::PrivateKey => [
                self::PRIVATE_KEY_BLOCK_BEGIN,
                self::addHeader($customComment) . Helper::EOL,
                chunk_split(
                    Strings::base64_encode($data),
                    self::CHUNK_SIZE,
                    Helper::EOL,
                ),
                $checksum,
                self::PRIVATE_KEY_BLOCK_END,
            ],
            ArmorType::Signature => [
                self::SIGNATURE_BEGIN,
                self::addHeader($customComment) . Helper::EOL,
                chunk_split(
                    Strings::base64_encode($data),
                    self::CHUNK_SIZE,
                    Helper::EOL,
                ),
                $checksum,
                self::SIGNATURE_END,
            ],
        };
        return implode($result);
    }

    /**
     * Whether the checksum line is written.
     * It is never written for version 6 keys (RFC 9580, section 6.1,
     * names transferable public keys and keyrings of version 6 keys;
     * secret keys are treated alike), for signatures that are all
     * version 6, or for an encrypted message that ends with a v2 SEIPD
     * packet.
     *
     * @param ArmorType $type
     * @param string $data
     * @return bool
     */
    private static function writeChecksum(ArmorType $type, string $data): bool
    {
        if (!Config::checksumRequired()) {
            return false;
        }
        try {
            $packets = [];
            $offset = 0;
            $length = strlen($data);
            while ($offset < $length) {
                $reader = PacketReader::read($data, $offset);
                $packets[] = [
                    $reader->getTag(),
                    ord($reader->getData()[0] ?? "\0"),
                ];
                $offset += $reader->getLength();
            }
        } catch (\Throwable) {
            return true;
        }
        if (empty($packets)) {
            return true;
        }
        $onlyV6 = static function (array $tags) use ($packets): bool {
            $versions = array_column(
                array_filter(
                    $packets,
                    static fn($packet) => in_array($packet[0], $tags, true),
                ),
                1,
            );
            return !empty($versions) &&
                count(array_filter($versions, static fn($v) => $v !== 6)) === 0;
        };
        return match ($type) {
            ArmorType::PublicKey, ArmorType::PrivateKey => !$onlyV6([
                PacketTag::PublicKey,
                PacketTag::SecretKey,
            ]),
            ArmorType::Signature, ArmorType::SignedMessage => !(
                $onlyV6([PacketTag::Signature]) &&
                count(array_filter(
                    $packets,
                    static fn($packet) => $packet[0] !== PacketTag::Signature,
                )) === 0
            ),
            ArmorType::Message => !(
                end($packets)[0] === PacketTag::SymEncryptedIntegrityProtectedData &&
                end($packets)[1] === 2
            ),
        };
    }

    /**
     * Add additional information to the armor of an OpenPGP binary packet block.
     *
     * @param string $customComment
     * @return string
     */
    private static function addHeader(string $customComment = ""): string
    {
        $headers = [];
        if (Config::showVersion()) {
            $headers[] = "Version: " . Config::VERSION . Helper::EOL;
        }
        if (Config::showComment()) {
            $headers[] = "Comment: " . Config::COMMENT . Helper::EOL;
        }
        if (!empty($customComment)) {
            $headers[] = "Comment: " . $customComment . Helper::EOL;
        }
        return implode($headers);
    }

    /**
     * Calculate a checksum over the given data and returns it base64 encoded
     *
     * @param string $data
     * @return string
     */
    private static function crc24Checksum(string $data): string
    {
        $crc = 0xb704ce;
        for ($i = 0, $len = strlen($data); $i < $len; $i++) {
            $crc ^= (ord($data[$i]) & 255) << 16;
            for ($j = 0; $j < 8; $j++) {
                $crc <<= 1;
                if ($crc & 0x1000000) {
                    $crc ^= 0x1864cfb;
                }
            }
        }
        return Strings::base64_encode(substr(pack("N", $crc & 0xffffff), 1));
    }
}
