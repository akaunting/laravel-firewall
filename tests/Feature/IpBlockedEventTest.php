<?php

namespace Akaunting\Firewall\Tests\Feature;

use Akaunting\Firewall\Events\AttackDetected;
use Akaunting\Firewall\Events\IpBlocked;
use Akaunting\Firewall\Middleware\Ip as IpMiddleware;
use Akaunting\Firewall\Middleware\Xss;
use Akaunting\Firewall\Models\Ip;
use Akaunting\Firewall\Models\Log;
use Akaunting\Firewall\Tests\TestCase;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Event;

class IpBlockedEventTest extends TestCase
{
    protected function attack(string $ip = '203.0.113.7'): Log
    {
        $log = Log::create(['ip' => $ip, 'level' => 'medium', 'middleware' => 'xss', 'user_id' => 0]);

        event(new AttackDetected($log));

        return $log;
    }

    public function testIpBlockedIsFiredOnAutoBlock()
    {
        Event::fake([IpBlocked::class]);

        $this->attack();
        $this->attack();

        Event::assertNotDispatched(IpBlocked::class);

        $log = $this->attack();

        Event::assertDispatched(IpBlocked::class, function (IpBlocked $event) use ($log) {
            return ($event->ip->ip === '203.0.113.7') && ($event->log->id === $log->id);
        });

        // Already blocked, no second event
        $this->attack();

        Event::assertDispatchedTimes(IpBlocked::class, 1);
    }
}
