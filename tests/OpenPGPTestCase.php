<?php declare(strict_types=1);

namespace OpenPGP\Tests;

use Faker\Factory as FakerFactory;
use OpenPGP\Common\Config;
use PHPUnit\Framework\TestCase;

/**
 * Base class for all OpenPGP test cases.
 */
abstract class OpenPGPTestCase extends TestCase
{
    protected $faker;

    protected function setUp(): void
    {
        $this->faker = FakerFactory::create();
    }

    protected function tearDown(): void
    {
        Config::setAllowDsa(false);
    }

    /**
     * Let the test sign and verify with the DSA keys of its fixtures
     * (RFC 9580, section 12.5 forbids it by default).
     */
    protected function allowDsa(): void
    {
        Config::setAllowDsa(true);
    }
}
