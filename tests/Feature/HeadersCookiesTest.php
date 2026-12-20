<?php

namespace Akaunting\Firewall\Tests\Feature;

use Akaunting\Firewall\Middleware\Lfi;
use Akaunting\Firewall\Middleware\Rfi;
use Akaunting\Firewall\Middleware\Sqli;
use Akaunting\Firewall\Middleware\Xss;
use Akaunting\Firewall\Models\Log;
use Akaunting\Firewall\Tests\TestCase;
use Illuminate\Http\Request;

class HeadersCookiesTest extends TestCase
{
    protected function request(string $method = 'GET', array $server = [], array $cookies = []): Request
    {
        $request = Request::create('/page', $method, [], $cookies, [], array_merge(['REMOTE_ADDR' => '203.0.113.9'], $server));

        $this->app->instance('request', $request);

        return $request;
    }

    public function testXssInUserAgentIsBlockedOnAnyMethod()
    {
        // xss checks inputs on post, put and patch only, headers come with every request
        $request = $this->request('GET', ['HTTP_USER_AGENT' => '<script>alert(1)</script>']);

        $this->assertEquals(403, $this->runMiddleware(Xss::class, $request));

        $log = Log::first();
        $this->assertSame('xss', $log->middleware);
        $this->assertStringContainsString('_header[user-agent]=<script>alert(1)</script>', $log->request);
    }

    public function testXssInReferrerIsBlocked()
    {
        $request = $this->request('GET', ['HTTP_REFERER' => 'https://evil.example/?q=<svg/onload=alert(1)>']);

        $this->assertEquals(403, $this->runMiddleware(Xss::class, $request));
    }

    public function testXssInCookieIsBlocked()
    {
        $request = $this->request('GET', [], ['name' => '"><img src=x onerror=alert(document.cookie)>']);

        $this->assertEquals(403, $this->runMiddleware(Xss::class, $request));
        $this->assertStringContainsString('_cookie[name]=', Log::first()->request);
    }

    public function testSensitiveCookiesAreMaskedInTheLog()
    {
        $request = $this->request('GET', [], [
            'remember_token' => 'secret-value',
            'name' => '<script>alert(1)</script>',
        ]);

        $this->assertEquals(403, $this->runMiddleware(Xss::class, $request));

        $this->assertStringNotContainsString('secret-value', Log::first()->request);
    }

    public function testLfiInCookieIsBlocked()
    {
        $request = $this->request('POST', [], ['template' => '../../../../etc/passwd']);

        $this->assertEquals(403, $this->runMiddleware(Lfi::class, $request));
    }

    public function testRealBrowsersAndCookiesPass()
    {
        $request = $this->request('POST', [
            'HTTP_USER_AGENT' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
            'HTTP_REFERER' => 'http://192.168.1.10:8000/1/dashboard?search=status:draft',
            'HTTP_ACCEPT' => 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        ], [
            'search' => 'q="akaunting" metadata:export',
            '_ga' => 'GA1.1.1234567890.1700000000',
            'CookieConsent' => "{stamp:'abc==',necessary:true,method:'explicit',region:'tr'}",
            'cart' => '[{"id":1,"qty":2,"name":"T-Shirt (L)"}]',
            'first_referrer' => 'http://203.0.113.5/landing',
            'filters' => 'select=all&order=desc&union=EU',
        ]);

        foreach ([Xss::class, Lfi::class, Rfi::class, Sqli::class] as $middleware) {
            $this->assertEquals('next', $this->runMiddleware($middleware, $request), $middleware);
        }

        $this->assertSame(0, Log::count());
    }

    public function testConfigsWithoutTheSettingsCheckNoHeaders()
    {
        $xss = config('firewall.middleware.xss');
        unset($xss['headers'], $xss['cookies']);
        config(['firewall.middleware.xss' => $xss]);

        $request = $this->request('GET', ['HTTP_USER_AGENT' => '<script>alert(1)</script>'], ['name' => '<script>alert(1)</script>']);

        $this->assertEquals('next', $this->runMiddleware(Xss::class, $request));
    }

    public function testHeadersAndCookiesCanBeTurnedOff()
    {
        config([
            'firewall.middleware.xss.headers' => [],
            'firewall.middleware.xss.cookies' => false,
        ]);

        $request = $this->request('GET', ['HTTP_USER_AGENT' => '<script>alert(1)</script>'], ['name' => '<script>alert(1)</script>']);

        $this->assertEquals('next', $this->runMiddleware(Xss::class, $request));
    }

    public function testOtherHeadersCanBeAdded()
    {
        config(['firewall.middleware.xss.headers' => ['X-Custom-Name']]);

        $request = $this->request('GET', ['HTTP_X_CUSTOM_NAME' => '<script>alert(1)</script>']);

        $this->assertEquals(403, $this->runMiddleware(Xss::class, $request));
    }

    public function testWhitelistDisabledAndExceptedRoutesStillSkip()
    {
        $server = ['HTTP_USER_AGENT' => '<script>alert(1)</script>'];

        config(['firewall.whitelist' => ['203.0.113.9']]);
        $this->assertEquals('next', $this->runMiddleware(Xss::class, $this->request('GET', $server)));

        config(['firewall.whitelist' => [], 'firewall.middleware.xss.routes.except' => ['page']]);
        $this->assertEquals('next', $this->runMiddleware(Xss::class, $this->request('GET', $server)));

        config(['firewall.middleware.xss.routes.except' => [], 'firewall.middleware.xss.enabled' => false]);
        $this->assertEquals('next', $this->runMiddleware(Xss::class, $this->request('GET', $server)));
    }
}
