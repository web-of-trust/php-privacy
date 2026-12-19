<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Packet\Signature;

use OpenPGP\Enum\AeadAlgorithm;
use OpenPGP\Enum\SignatureSubpacketType;
use OpenPGP\Enum\SymmetricAlgorithm;
use OpenPGP\Packet\SignatureSubpacket;
use phpseclib4\Common\Functions\Strings;

/**
 * PreferredAeadCiphers sub-packet class
 *
 * @package  OpenPGP
 * @category Packet
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class PreferredAeadCiphers extends SignatureSubpacket
{
    /**
     * Constructor
     *
     * @param string $data
     * @param bool $critical
     * @return self
     */
    public function __construct(string $data, bool $critical = false)
    {
        parent::__construct(
            SignatureSubpacketType::PreferredAeadCiphers,
            $data,
            $critical,
        );
    }

    /**
     * Get the preferred pairs of symmetric and AEAD algorithm, in order of
     * preference; pairs with an algorithm that is not known are left out.
     *
     * @return array
     */
    public function getPreferredCiphers(): array
    {
        $ciphers = [];
        foreach (str_split($this->getData(), 2) as $pair) {
            if (strlen($pair) !== 2) {
                continue;
            }
            $symmetric = SymmetricAlgorithm::tryFrom(ord($pair[0]));
            $aead = AeadAlgorithm::tryFrom(ord($pair[1]));
            if ($symmetric !== null && $aead !== null) {
                $ciphers[] = [$symmetric, $aead];
            }
        }
        return $ciphers;
    }

    /**
     * Get preferred aeads by given symmetric
     *
     * @param SymmetricAlgorithm $symmetric
     * @return array
     */
    public function getPreferredAeads(SymmetricAlgorithm $symmetric): array
    {
        $aeads = [];
        $data = $this->getData();
        while (strlen($data) > 0) {
            $ciphers = str_split(Strings::shift($data, 2));
            if (count($ciphers) == 2) {
                $preferred = SymmetricAlgorithm::from($ciphers[0]);
                if ($symmetric == $preferred) {
                    $aeads[] = AeadAlgorithm::from($ciphers[1]);
                }
            }
        }

        return $aeads;
    }
}
