<?php

namespace Akaunting\Firewall\Tests\Feature;

use Akaunting\Firewall\Middleware\Geo;
use Akaunting\Firewall\Tests\TestCase;
use Illuminate\Support\Facades\Http;

class GeoTest extends TestCase
{
    protected function handle(string $ip = '203.0.113.9')
    {
        $request = $this->makeRequest('/', 'GET', [], ['REMOTE_ADDR' => $ip]);

        $response = (new Geo())->handle($request, $this->getNextClosure());

        return ($response === 'next') ? $response : $response->getStatusCode();
    }

    protected function fakeIpApi()
    {
        Http::fake([
            'ip-api.com/*' => Http::response([
                'continent' => 'Europe',
                'country' => 'Turkey',
                'regionName' => 'Istanbul',
                'city' => 'Istanbul',
            ]),
        ]);
    }

    public function testShouldAllowWithoutLists()
    {
        Http::fake();

        $this->assertEquals('next', $this->handle());

        Http::assertNothingSent();
    }

    public function testShouldBlockCountry()
    {
        $this->fakeIpApi();

        config(['firewall.middleware.geo.countries.block' => ['Turkey']]);

        $this->assertEquals(403, $this->handle());
    }

    public function testShouldAllowCountry()
    {
        $this->fakeIpApi();

        config(['firewall.middleware.geo.countries.allow' => ['Turkey']]);

        $this->assertEquals('next', $this->handle());
    }

    public function testShouldAllowWhenServiceFails()
    {
        Http::fake(['ip-api.com/*' => Http::response('Server Error', 500)]);

        config(['firewall.middleware.geo.countries.block' => ['Turkey']]);

        $this->assertEquals('next', $this->handle());
    }

    public function testIp2LocationIoWithoutKey()
    {
        Http::fake([
            'api.ip2location.io/*' => Http::response([
                'country_code' => 'TR',
                'country_name' => 'Turkey',
                'region_name' => 'Istanbul',
                'city_name' => 'Istanbul',
                'latitude' => 41.0,
                'longitude' => 28.9,
                'zip_code' => '34000',
                'time_zone' => '+03:00',
                'asn' => '1',
                'as' => 'Example',
            ]),
        ]);

        config([
            'firewall.middleware.geo.service' => 'ip2locationio',
            'firewall.middleware.geo.countries.block' => ['Turkey'],
        ]);

        $this->assertEquals(403, $this->handle());

        Http::assertSent(fn ($request) => ! str_contains($request->url(), 'key='));
    }

    public function testIpdataUsesItsOwnKey()
    {
        Http::fake(['api.ipdata.co/*' => Http::response(['continent_name' => 'Europe', 'country_name' => 'Turkey', 'region_name' => 'Istanbul', 'city' => 'Istanbul'])]);

        config([
            'firewall.middleware.geo.service' => 'ipdata',
            'firewall.middleware.geo.keys.ipdata' => 'ipdata-secret',
            'firewall.middleware.geo.keys.ipstack' => 'ipstack-secret',
            'firewall.middleware.geo.countries.block' => ['Turkey'],
        ]);

        $this->assertEquals(403, $this->handle());

        Http::assertSent(fn ($request) => str_contains($request->url(), 'api-key=ipdata-secret'));
    }

    public function testKeysAreReadFromConfig()
    {
        Http::fake(['ipinfo.io/*' => Http::response(['country' => 'TR', 'region' => 'Istanbul', 'city' => 'Istanbul'])]);

        config([
            'firewall.middleware.geo.service' => 'ipinfo',
            'firewall.middleware.geo.keys.ipinfo' => 'from-config',
            'firewall.middleware.geo.countries.block' => ['TR'],
        ]);

        $this->assertEquals(403, $this->handle());

        Http::assertSent(fn ($request) => str_contains($request->url(), 'token=from-config'));
    }

    public function testKeysFallBackToEnvForOldConfigs()
    {
        Http::fake(['ipinfo.io/*' => Http::response(['country' => 'TR', 'region' => 'Istanbul', 'city' => 'Istanbul'])]);

        $geo = config('firewall.middleware.geo');
        unset($geo['keys']);
        $geo['service'] = 'ipinfo';
        $geo['countries']['block'] = ['TR'];
        config(['firewall.middleware.geo' => $geo]);

        putenv('IPINFO_KEY=from-env');
        $_ENV['IPINFO_KEY'] = $_SERVER['IPINFO_KEY'] = 'from-env';

        try {
            $this->handle();
        } finally {
            putenv('IPINFO_KEY');
            unset($_ENV['IPINFO_KEY'], $_SERVER['IPINFO_KEY']);
        }

        Http::assertSent(fn ($request) => str_contains($request->url(), 'token=from-env'));
    }

    public function testCanBlockWhenServiceFails()
    {
        Http::fake(['ip-api.com/*' => Http::response('Server Error', 500)]);

        config([
            'firewall.middleware.geo.countries.allow' => ['Turkey'],
            'firewall.middleware.geo.on_failure' => 'block',
        ]);

        $this->assertEquals(403, $this->handle());
    }

    public function testPrivateIpsAreNotLookedUp()
    {
        Http::fake();

        config([
            'firewall.middleware.geo.countries.allow' => ['Turkey'],
            'firewall.middleware.geo.on_failure' => 'block',
        ]);

        foreach (['127.0.0.1', '10.0.0.5', '192.168.1.20', '::1'] as $ip) {
            $this->assertEquals('next', $this->handle($ip), $ip);
        }

        Http::assertNothingSent();
    }

    public function testIncompleteResponseDoesNotBreakTheRequest()
    {
        Http::fake(['api.ipregistry.co/*' => Http::response(['location' => ['country' => ['name' => 'Turkey']]])]);

        config([
            'firewall.middleware.geo.service' => 'ipregistry',
            'firewall.middleware.geo.countries.block' => ['Turkey'],
        ]);

        $this->assertEquals(403, $this->handle());
    }
}
