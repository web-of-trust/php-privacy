<?php declare(strict_types=1);

namespace OpenPGP\Tests\Packet;

use OpenPGP\Packet\ImageUserAttribute;
use OpenPGP\Packet\UserAttribute;
use OpenPGP\Packet\UserAttributeSubpacket;
use OpenPGP\Packet\UserId;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for user id & attribute packet.
 */
class UserIdTest extends OpenPGPTestCase
{
    public function testUserId()
    {
        $name = $this->faker->unique()->name();
        $email = $this->faker->unique()->safeEmail();
        $comment = $this->faker->unique()->sentence(3);

        $userId = new UserId(implode(" ", [$name, "($comment)", "<$email>"]));
        $this->assertSame($name, $userId->getName());
        $this->assertSame($email, $userId->getEmail());
        $this->assertSame($comment, $userId->getComment());

        $clone = UserId::fromBytes($userId->toBytes());
        $this->assertSame($name, $clone->getName());
        $this->assertSame($email, $clone->getEmail());
        $this->assertSame($comment, $clone->getComment());
    }

    public function testUserAttribute()
    {
        $imageAttr = ImageUserAttribute::fromImageData(random_bytes(10));
        $userAttr = new UserAttributeSubpacket(
            $this->faker->numberBetween(2, 10),
            random_bytes(10)
        );

        $packet = new UserAttribute([$imageAttr, $userAttr]);
        $this->assertSame($imageAttr, $packet->getAttributes()[0]);
        $this->assertSame($userAttr, $packet->getAttributes()[1]);

        $clone = UserAttribute::fromBytes($packet->toBytes());
        $this->assertEquals($imageAttr, $clone->getAttributes()[0]);
        $this->assertEquals($userAttr, $clone->getAttributes()[1]);
    }
}
