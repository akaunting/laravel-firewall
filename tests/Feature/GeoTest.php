<?php

namespace Akaunting\Firewall\Tests\Feature;

use Akaunting\Firewall\Middleware\Geo;
use Akaunting\Firewall\Tests\TestCase;
use Illuminate\Support\Facades\Http;

class GeoTest extends TestCase
{
    protected function handle()
    {
        $response = (new Geo())->handle($this->app->request, $this->getNextClosure());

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
}
