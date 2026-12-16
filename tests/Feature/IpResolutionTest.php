<?php

namespace Akaunting\Firewall\Tests\Feature;

use Akaunting\Firewall\Middleware\Ip;
use Akaunting\Firewall\Middleware\Whitelist;
use Akaunting\Firewall\Middleware\Xss;
use Akaunting\Firewall\Models\Ip as Model;
use Akaunting\Firewall\Tests\TestCase;

class IpResolutionTest extends TestCase
{
    public const ATTACKER = '203.0.113.7';
    public const CLOUDFLARE_EDGE = '172.64.10.20';
    public const VISITOR = '198.51.100.23';

    public function testHeaderFromNonCloudflareClientIsIgnoredForWhitelist()
    {
        config(['firewall.whitelist' => [self::VISITOR]]);

        $request = $this->makeRequest('/', 'GET', ['foo' => '<script>alert(1)</script>'], [
            'REMOTE_ADDR' => self::ATTACKER,
            'HTTP_CF_CONNECTING_IP' => self::VISITOR,
        ]);

        $this->assertEquals(403, $this->runMiddleware(Whitelist::class, $request));
        $this->assertEquals(403, $this->runMiddleware(Xss::class, $request));
    }

    public function testHeaderFromNonCloudflareClientCanNotEvadeBlock()
    {
        Model::create(['ip' => self::ATTACKER, 'log_id' => 1]);

        $request = $this->makeRequest('/', 'GET', [], [
            'REMOTE_ADDR' => self::ATTACKER,
            'HTTP_CF_CONNECTING_IP' => self::VISITOR,
        ]);

        $this->assertEquals(403, $this->runMiddleware(Ip::class, $request));
    }

    public function testHeaderFromCloudflareIsUsed()
    {
        Model::create(['ip' => self::VISITOR, 'log_id' => 1]);

        $request = $this->makeRequest('/', 'GET', [], [
            'REMOTE_ADDR' => self::CLOUDFLARE_EDGE,
            'HTTP_CF_CONNECTING_IP' => self::VISITOR,
        ]);

        $this->assertEquals(403, $this->runMiddleware(Ip::class, $request));
    }

    public function testHeaderFromCloudflareOverIpv6IsUsed()
    {
        Model::create(['ip' => self::VISITOR, 'log_id' => 1]);

        $request = $this->makeRequest('/', 'GET', [], [
            'REMOTE_ADDR' => '2606:4700:10::6816:1',
            'HTTP_CF_CONNECTING_IP' => self::VISITOR,
        ]);

        $this->assertEquals(403, $this->runMiddleware(Ip::class, $request));
    }

    public function testInvalidHeaderValueIsIgnored()
    {
        config(['firewall.whitelist' => [self::CLOUDFLARE_EDGE]]);

        $request = $this->makeRequest('/', 'GET', [], [
            'REMOTE_ADDR' => self::CLOUDFLARE_EDGE,
            'HTTP_CF_CONNECTING_IP' => '1.1.1.1?fields=country#',
        ]);

        $this->assertEquals('next', $this->runMiddleware(Whitelist::class, $request));
    }

    public function testTrustModeAlwaysUsesHeader()
    {
        config(['firewall.cloudflare' => 'trust']);
        Model::create(['ip' => self::VISITOR, 'log_id' => 1]);

        $request = $this->makeRequest('/', 'GET', [], [
            'REMOTE_ADDR' => '10.0.0.5',
            'HTTP_CF_CONNECTING_IP' => self::VISITOR,
        ]);

        $this->assertEquals(403, $this->runMiddleware(Ip::class, $request));
    }

    public function testOffModeIgnoresHeader()
    {
        config(['firewall.cloudflare' => 'off']);
        Model::create(['ip' => self::VISITOR, 'log_id' => 1]);

        $request = $this->makeRequest('/', 'GET', [], [
            'REMOTE_ADDR' => self::CLOUDFLARE_EDGE,
            'HTTP_CF_CONNECTING_IP' => self::VISITOR,
        ]);

        $this->assertEquals('next', $this->runMiddleware(Ip::class, $request));
    }
}
