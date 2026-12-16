<?php

namespace Akaunting\Firewall\Tests\Feature;

use Akaunting\Firewall\Middleware\Rfi;
use Akaunting\Firewall\Tests\TestCase;

class RfiTest extends TestCase
{
    public function testShouldAllow()
    {
        $this->assertEquals('next', (new Rfi())->handle($this->app->request, $this->getNextClosure()));
    }

    public function testShouldBlock()
    {
        $this->app->request->query->set('foo', 'https://attacker.example.com/evil.php');

        $this->assertEquals('403', (new Rfi())->handle($this->app->request, $this->getNextClosure())->getStatusCode());
    }

    public function testShouldBlockWhenFollowedByHarmlessInput()
    {
        $this->app->request->query->set('foo', 'https://attacker.example.com/evil.php');
        $this->app->request->query->set('zzz', 'harmless');

        $this->assertEquals(403, $this->runMiddleware(Rfi::class));
    }

    public function testShouldAllowOwnDomain()
    {
        $request = $this->makeRequest('http://akaunting.test/', 'GET', ['foo' => 'https://akaunting.test/invoices/1']);

        $this->assertEquals('next', $this->runMiddleware(Rfi::class, $request));
    }

    public function testShouldBlockLookAlikeOfOwnDomain()
    {
        $request = $this->makeRequest('http://akaunting.test/', 'GET', ['foo' => 'https://akaunting.test.attacker.example.com/evil.php']);

        $this->assertEquals(403, $this->runMiddleware(Rfi::class, $request));
    }

    public function testShouldBlockOwnDomainAsUserInfo()
    {
        $request = $this->makeRequest('http://akaunting.test/', 'GET', ['foo' => 'https://akaunting.test@attacker.example.com/evil.php']);

        $this->assertEquals(403, $this->runMiddleware(Rfi::class, $request));
    }

    public function testShouldAllowConfiguredException()
    {
        config(['firewall.middleware.rfi.exceptions' => ['https://akaunting.com']]);

        $this->app->request->query->set('foo', 'https://akaunting.com/apps');
        $this->assertEquals('next', $this->runMiddleware(Rfi::class));

        $this->app->request->query->set('foo', 'https://akaunting.com.attacker.example.com/evil.php');
        $this->assertEquals(403, $this->runMiddleware(Rfi::class));
    }

    public function testDoesNotFetchRemoteContent()
    {
        \Illuminate\Support\Facades\Http::fake();

        $this->app->request->query->set('foo', 'https://attacker.example.com/evil.php');
        $this->runMiddleware(Rfi::class);

        \Illuminate\Support\Facades\Http::assertNothingSent();
    }
}
