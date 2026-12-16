<?php

namespace Akaunting\Firewall\Tests\Feature;

use Akaunting\Firewall\Events\AttackDetected;
use Akaunting\Firewall\Models\Ip;
use Akaunting\Firewall\Models\Log;
use Akaunting\Firewall\Tests\TestCase;

class BlockIpTest extends TestCase
{
    protected function attack(string $ip = '203.0.113.7')
    {
        $log = Log::create(['ip' => $ip, 'level' => 'medium', 'middleware' => 'xss', 'user_id' => 0]);

        event(new AttackDetected($log));

        return $log;
    }

    public function testBlocksWhenAttemptsReached()
    {
        foreach (range(1, 2) as $i) {
            $this->attack();
        }

        $this->assertSame(0, Ip::blocked('203.0.113.7')->count());

        $this->attack();

        $this->assertSame(1, Ip::blocked('203.0.113.7')->count());
    }

    public function testBlocksWhenConcurrentRequestsSkipTheExactCount()
    {
        // Two parallel requests both write their log before either counts, so
        // the listener sees 2 and then 4, never exactly 3.
        foreach (range(1, 3) as $i) {
            Log::create(['ip' => '203.0.113.7', 'level' => 'medium', 'middleware' => 'xss', 'user_id' => 0]);
        }

        $this->attack();

        $this->assertSame(1, Ip::blocked('203.0.113.7')->count());
    }

    public function testDoesNotBlockTwice()
    {
        foreach (range(1, 6) as $i) {
            $this->attack();
        }

        $this->assertSame(1, Ip::blocked('203.0.113.7')->count());
    }

    public function testMiddlewareWithoutAutoBlockNeverBlocks()
    {
        foreach (range(1, 3) as $i) {
            $log = Log::create(['ip' => '203.0.113.7', 'level' => 'medium', 'middleware' => 'whitelist', 'user_id' => 0]);

            event(new AttackDetected($log));
        }

        $this->assertSame(0, Ip::blocked('203.0.113.7')->count());
    }
}
