<?php

namespace Akaunting\Firewall\Tests\Feature;

use Akaunting\Firewall\Events\AttackDetected;
use Akaunting\Firewall\Middleware\Geo;
use Akaunting\Firewall\Models\Ip;
use Akaunting\Firewall\Models\Log;
use Akaunting\Firewall\Notifications\AttackDetected as Notification;
use Akaunting\Firewall\Tests\TestCase;
use Carbon\Carbon;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Notification as NotificationFacade;
use Illuminate\Support\Facades\DB;

class FloodTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        config(['firewall.notifications.mail.enabled' => true]);

        // Notifications only, no auto block, so every attack reaches the listener
        config(['firewall.middleware.xss.auto_block' => []]);

        NotificationFacade::fake();
        Cache::flush();
    }

    protected function attack(string $ip, string $middleware = 'xss'): void
    {
        $log = Log::create(['ip' => $ip, 'level' => 'medium', 'middleware' => $middleware, 'user_id' => 0]);

        event(new AttackDetected($log));
    }

    public function testSameIpNotifiesOncePerPeriod()
    {
        foreach (range(1, 5) as $i) {
            $this->attack('203.0.113.7');
        }

        NotificationFacade::assertSentTimes(Notification::class, 1);

        $this->attack('203.0.113.7', 'sqli');

        NotificationFacade::assertSentTimes(Notification::class, 2);

        $this->travel(5 * 60 + 1)->seconds();

        $this->attack('203.0.113.7');

        NotificationFacade::assertSentTimes(Notification::class, 3);
    }

    public function testManyIpsAreCappedPerMinute()
    {
        foreach (range(1, 25) as $i) {
            $this->attack('203.0.113.' . $i);
        }

        NotificationFacade::assertSentTimes(Notification::class, 10);
    }

    public function testThrottleCanBeTurnedOff()
    {
        config(['firewall.notifications_throttle' => ['same_ip' => 0, 'per_minute' => 0]]);

        foreach (range(1, 15) as $i) {
            $this->attack('203.0.113.7');
        }

        NotificationFacade::assertSentTimes(Notification::class, 15);
    }

    public function testGeoLocationIsCached()
    {
        Http::fake(['ip-api.com/*' => Http::response(['continent' => 'Europe', 'country' => 'Turkey', 'regionName' => 'Istanbul', 'city' => 'Istanbul'])]);

        config(['firewall.middleware.geo.countries.block' => ['Turkey']]);

        foreach (range(1, 3) as $i) {
            $this->assertEquals(403, $this->runMiddleware(Geo::class, $this->publicRequest()));
        }

        Http::assertSentCount(1);
    }

    public function testGeoFailureIsCachedBriefly()
    {
        Http::fake(['ip-api.com/*' => Http::response('Down', 500)]);

        config(['firewall.middleware.geo.countries.block' => ['Turkey']]);

        $this->assertEquals('next', $this->runMiddleware(Geo::class, $this->publicRequest()));
        $this->assertEquals('next', $this->runMiddleware(Geo::class, $this->publicRequest()));

        Http::assertSentCount(1);

        $this->travel(61)->seconds();

        $this->runMiddleware(Geo::class, $this->publicRequest());

        Http::assertSentCount(2);
    }

    public function testGeoCacheCanBeTurnedOff()
    {
        Http::fake(['ip-api.com/*' => Http::response(['continent' => 'Europe', 'country' => 'Turkey', 'regionName' => 'Istanbul', 'city' => 'Istanbul'])]);

        config(['firewall.middleware.geo.countries.block' => ['Turkey'], 'firewall.middleware.geo.cache' => 0]);

        $this->runMiddleware(Geo::class, $this->publicRequest());
        $this->runMiddleware(Geo::class, $this->publicRequest());

        Http::assertSentCount(2);
    }

    public function testPruneKeepsRecentLogsAndLogsOfBlockedIps()
    {
        $old = Carbon::now()->subDays(40);

        $stale = Log::create(['ip' => '203.0.113.1', 'level' => 'medium', 'middleware' => 'xss', 'user_id' => 0]);
        $trashed = Log::create(['ip' => '203.0.113.2', 'level' => 'medium', 'middleware' => 'xss', 'user_id' => 0]);
        $blocked = Log::create(['ip' => '203.0.113.3', 'level' => 'medium', 'middleware' => 'xss', 'user_id' => 0]);
        $recent = Log::create(['ip' => '203.0.113.4', 'level' => 'medium', 'middleware' => 'xss', 'user_id' => 0]);

        Log::whereIn('id', [$stale->id, $trashed->id, $blocked->id])->update(['created_at' => $old]);
        $trashed->delete();

        Ip::create(['ip' => '203.0.113.3', 'log_id' => $blocked->id]);

        $this->artisan('firewall:prune', ['--days' => 30])->assertExitCode(0);

        $this->assertEqualsCanonicalizing([$blocked->id, $recent->id], Log::withTrashed()->pluck('id')->all());
    }

    public function testPruneIsOffWhenConfigLeavesItOut()
    {
        $log = Log::create(['ip' => '203.0.113.1', 'level' => 'medium', 'middleware' => 'xss', 'user_id' => 0]);
        Log::whereKey($log->id)->update(['created_at' => Carbon::now()->subYears(2)]);

        config(['firewall.log' => ['max_request_size' => 2048]]);

        $this->artisan('firewall:prune')->assertExitCode(0);

        $this->assertSame(1, Log::count());

        config(['firewall.log.prune_after' => 30]);

        $this->artisan('firewall:prune')->assertExitCode(0);

        $this->assertSame(0, Log::count());
    }

    public function testLogIndexesExist()
    {
        // Schema::getIndexes() only exists from Laravel 11, the tests run on SQLite
        $indexes = collect(DB::select("PRAGMA index_list('firewall_logs')"))->pluck('name')->all();

        $this->assertContains('firewall_logs_ip_middleware_created_at_index', $indexes);
        $this->assertContains('firewall_logs_created_at_index', $indexes);
    }

    protected function publicRequest()
    {
        return $this->makeRequest('/', 'GET', [], ['REMOTE_ADDR' => '203.0.113.9']);
    }
}
