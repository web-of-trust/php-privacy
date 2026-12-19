<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Packet\Signature;

use OpenPGP\Enum\HashAlgorithm;
use OpenPGP\Enum\SignatureSubpacketType;
use OpenPGP\Packet\SignatureSubpacket;

/**
 * PreferredHashAlgorithms sub-packet class
 *
 * @package  OpenPGP
 * @category Packet
 * @author   Nguyen Van Nguyen - nguyennv1981@gmail.com
 */
class PreferredHashAlgorithms extends SignatureSubpacket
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
            SignatureSubpacketType::PreferredHashAlgorithms,
            $data,
            $critical,
        );
    }

    /**
     * Get preferences
     *
     * @return array
     */
    public function getPreferences(): array
    {
        // Algorithms that are not known are left out.
        return array_values(
            array_filter(
                array_map(
                    static fn($pref) => HashAlgorithm::tryFrom($pref),
                    str_split($this->getData()),
                ),
            ),
        );
    }
}
