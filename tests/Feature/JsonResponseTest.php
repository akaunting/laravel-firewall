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

class JsonResponseTest extends TestCase
{
    public function testJsonResponseForRequestsThatWantJson()
    {
        $request = $this->makeRequest('/api/items', 'GET', ['q' => '<script>alert(1)</script>'], ['HTTP_ACCEPT' => 'application/json']);

        $response = (new Xss())->handle($request, $this->getNextClosure());

        $this->assertSame(403, $response->getStatusCode());
        $this->assertSame(['message' => trans('firewall::responses.block.message')], $response->getData(true));
    }

    public function testPlainResponseStaysForBrowsers()
    {
        $request = $this->makeRequest('/items', 'GET', ['q' => '<script>alert(1)</script>']);

        $response = (new Xss())->handle($request, $this->getNextClosure());

        $this->assertSame(403, $response->getStatusCode());
        $this->assertSame(trans('firewall::responses.block.message'), $response->getContent());
    }

    public function testCustomResponseWinsOverJson()
    {
        config(['firewall.responses.block.redirect' => '/blocked']);

        $request = $this->makeRequest('/api/items', 'GET', ['q' => '<script>alert(1)</script>'], ['HTTP_ACCEPT' => 'application/json']);

        $response = (new Xss())->handle($request, $this->getNextClosure());

        $this->assertTrue($response->isRedirect());
    }
}
