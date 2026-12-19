<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\KeyMaterial;

use OpenPGP\Common\Helper;
use OpenPGP\Contracts\KeyMaterial\HasEcPrivateKeyInterface;
use OpenPGP\Contracts\KeyMaterial\KeyMaterialInterface;
use OpenPGP\Enum\EcAlgorithm;
use phpseclib4\Crypt\Common\PrivateKey;
use phpseclib4\Crypt\Common\PublicKey;
use phpseclib4\Crypt\EC;
use phpseclib4\Crypt\EC\Curves\Curve25519;
use phpseclib4\Crypt\EC\Curves\Ed25519;
use phpseclib4\Crypt\EC\PrivateKey as EcPrivateKey;
use phpseclib4\Crypt\EC\PublicKey as EcPublicKey;
use phpseclib4\Crypt\EC\Formats\Keys\MontgomeryPrivate;
use phpseclib4\Crypt\EC\Formats\Keys\PKCS8;
use phpseclib4\Math\BigInteger;

/**
 * EC secret key material class
 *
 * @package  OpenPGP
 * @category KeyMaterial
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
abstract class EcSecretKeyMaterial implements
    HasEcPrivateKeyInterface, KeyMaterialInterface
{
    /**
     * phpseclib4 EC private key
     */
    protected readonly EcPrivateKey $privateKey;

    /**
     * Constructor
     *
     * @param BigInteger $d
     * @param EcPublicKeyMaterial $publicMaterial
     * @return self
     */
    public function __construct(
        private readonly BigInteger $d,
        private readonly EcPublicKeyMaterial $publicMaterial,
    ) {
        $format = "PKCS8";
        $params = $publicMaterial->getParameters();
        $curve = $params["curve"];
        if ($curve instanceof Curve25519) {
            $key = strrev($d->toBytes());
            $format = "MontgomeryPrivate";
        } elseif ($curve instanceof Ed25519) {
            // The seed is an MPI, which drops leading zero octets
            // (RFC 9580, section 3.2); Ed25519 needs all 32 octets.
            $arr = $curve->extractSecret(
                str_pad($d->toBytes(), Ed25519::SIZE, "\x00", STR_PAD_LEFT),
            );
            $key = PKCS8::savePrivateKey(
                $arr["dA"],
                $curve,
                $params["QA"],
                $arr["secret"],
            );
        } else {
            $key = PKCS8::savePrivateKey($d, $curve, $params["QA"]);
        }
        $this->privateKey = EC::loadPrivateKeyFormat($format, $key);
    }

    /**
     * Get private key d
     *
     * @return BigInteger
     */
    public function getD(): BigInteger
    {
        return $this->d;
    }

    /**
     * {@inheritdoc}
     */
    public function getPrivateKey(): PrivateKey
    {
        return $this->privateKey;
    }

    /**
     * {@inheritdoc}
     */
    public function getPublicKey(): PublicKey
    {
        return $this->privateKey->getPublicKey();
    }

    /**
     * {@inheritdoc}
     */
    public function getEcPrivateKey(): EcPrivateKey
    {
        return $this->privateKey;
    }

    /**
     * {@inheritdoc}
     */
    public function getEcPublicKey(): EcPublicKey
    {
        return $this->privateKey->getPublicKey();
    }

    /**
     * {@inheritdoc}
     */
    public function getPublicMaterial(): KeyMaterialInterface
    {
        return $this->publicMaterial;
    }

    /**
     * {@inheritdoc}
     */
    public function getKeyLength(): int
    {
        return $this->publicMaterial->getKeyLength();
    }

    /**
     * {@inheritdoc}
     */
    public function getParameters(): array
    {
        $params = $this->publicMaterial->getParameters();
        $curve = $params["curve"];
        if ($curve instanceof Curve25519) {
            return MontgomeryPrivate::load(
                $this->privateKey->toString("MontgomeryPrivate"),
            );
        } else {
            return PKCS8::load($this->privateKey->toString("PKCS8"));
        }
    }

    /**
     * {@inheritdoc}
     */
    public function isValid(): bool
    {
        if ($this->publicMaterial instanceof EcPublicKeyMaterial) {
            $curve = $this->publicMaterial->getEcAlgorithm();
            switch ($curve) {
                case EcAlgorithm::Ed25519:
                    return $this->publicMaterial
                        ->getQ()
                        ->equals(
                            Helper::bin2BigInt(
                                "\x40" .
                                    $this->privateKey->getEncodedCoordinates(),
                            ),
                        );
                case EcAlgorithm::Curve25519:
                    return $this->publicMaterial
                        ->getQ()
                        ->equals(
                            Helper::bin2BigInt(
                                "\x40" .
                                    self::encodedPublicKey(
                                        $this->privateKey,
                                        32,
                                    ),
                            ),
                        );
                default:
                    $params = $this->publicMaterial->getParameters();
                    $QA = $params["QA"];
                    $curve = $params["curve"];
                    [$x, $y] = $curve->multiplyPoint(
                        $curve->getBasePoint(),
                        $this->d,
                    );
                    return $x->equals($QA[0]) && $y->equals($QA[1]);
            }
        }
        return false;
    }

    /**
     * {@inheritdoc}
     */
    public function toBytes(): string
    {
        return implode([pack("n", $this->d->getLength()), $this->d->toBytes()]);
    }

    /**
     * Return the encoded public key of a Montgomery private key with its
     * full length. The u-coordinate is little-endian, so a value with a
     * zero most significant octet is padded with "\0" on the right.
     *
     * @param EcPrivateKey $privateKey
     * @param int $size 32 for Curve25519
     * @return string
     */
    public static function encodedPublicKey(
        EcPrivateKey $privateKey,
        int $size,
    ): string {
        return str_pad(
            $privateKey->getEncodedCoordinates(),
            $size,
            "\0",
            STR_PAD_RIGHT,
        );
    }
}
