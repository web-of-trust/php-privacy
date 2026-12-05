<?php declare(strict_types=1);
/**
 * This file is part of the PHP Privacy project.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace OpenPGP\Enum;

/**
 * Encryption key selection enum.
 * Which encryption-capable keys of a recipient a message is encrypted to.
 *
 * @package  OpenPGP
 * @category Enum
 */
enum EncryptionKeySelection
{
    /**
     * The newest valid encryption key of each recipient (default).
     */
    case Newest;

    /**
     * Every valid encryption key of each recipient that can be used here,
     * one PKESK packet per key.
     * With a traditional and a post-quantum key the message is not
     * post-quantum secure (RFC 9980, sections 3.1 and 8.1).
     */
    case All;

    /**
     * Only post-quantum (PQ/T) encryption keys: the newest valid one of
     * each recipient. Encryption fails if a recipient has none, since the
     * message is post-quantum secure only if all recipient keys are
     * (RFC 9980, section 3.1).
     */
    case PostQuantum;
}
