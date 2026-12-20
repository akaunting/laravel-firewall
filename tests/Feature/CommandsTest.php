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

class CommandsTest extends TestCase
{
    protected function attack(string $ip = '203.0.113.7'): Log
    {
        $log = Log::create(['ip' => $ip, 'level' => 'medium', 'middleware' => 'xss', 'user_id' => 0]);

        event(new AttackDetected($log));

        return $log;
    }

    public function testBlockCommand()
    {
        Event::fake([IpBlocked::class]);

        $this->artisan('firewall:block', ['ip' => '198.51.100.4'])->assertSuccessful();

        $this->assertSame(1, Ip::blocked('198.51.100.4')->count());
        Event::assertDispatched(IpBlocked::class, fn (IpBlocked $event) => ($event->ip->ip === '198.51.100.4') && ($event->log === null));

        // Blocking twice keeps one record
        $this->artisan('firewall:block', ['ip' => '198.51.100.4'])->assertSuccessful();
        $this->assertSame(1, Ip::blocked('198.51.100.4')->count());

        $this->artisan('firewall:block', ['ip' => 'not-an-ip'])->assertFailed();
        $this->assertSame(1, Ip::count());
    }

    public function testManualBlockStaysUntilUnblocked()
    {
        $this->artisan('firewall:block', ['ip' => '198.51.100.4']);

        $this->travel(30)->days();

        // The scheduled run unblocks by period, manual blocks have none
        $this->artisan('firewall:unblockip')->assertSuccessful();
        $this->assertSame(1, Ip::blocked('198.51.100.4')->count());

        $request = $this->makeRequest('/', 'GET', [], ['REMOTE_ADDR' => '198.51.100.4']);
        $this->assertEquals(403, $this->runMiddleware(IpMiddleware::class, $request));

        $this->artisan('firewall:unblockip', ['ip' => '198.51.100.4'])->assertSuccessful();
        $this->assertSame(0, Ip::blocked('198.51.100.4')->count());

        $this->assertEquals('next', $this->runMiddleware(IpMiddleware::class, $request));
    }

    public function testUnblockUnknownIp()
    {
        $this->artisan('firewall:unblockip', ['ip' => '198.51.100.9'])->assertFailed();
    }

    public function testListCommand()
    {
        $this->artisan('firewall:list')->expectsOutputToContain('No IP is blocked')->assertSuccessful();

        foreach (range(1, 3) as $i) {
            $this->attack('203.0.113.7');
        }

        $this->artisan('firewall:block', ['ip' => '198.51.100.4']);

        // Laravel 10 and 11 send the output to the console mock otherwise
        $this->withoutMockingConsoleOutput();

        $this->assertSame(0, Artisan::call('firewall:list'));

        $output = Artisan::output();

        foreach (['203.0.113.7', 'xss', '198.51.100.4', 'manual', 'firewall:unblockip 198.51.100.4'] as $text) {
            $this->assertStringContainsString($text, $output);
        }
    }
}
