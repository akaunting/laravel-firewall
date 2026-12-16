<?php

namespace Akaunting\Firewall\Tests\Feature;

use Akaunting\Firewall\Middleware\Sqli;
use Akaunting\Firewall\Tests\TestCase;

class RoutesTest extends TestCase
{
    public const PAYLOAD = "1' union select password from users--";

    public function testOnlyWithOneRoute()
    {
        config(['firewall.middleware.sqli.routes.only' => ['contact']]);

        $this->assertEquals(403, $this->runMiddleware(Sqli::class, $this->makeRequest('/contact', 'GET', ['q' => self::PAYLOAD])));
        $this->assertEquals('next', $this->runMiddleware(Sqli::class, $this->makeRequest('/about', 'GET', ['q' => self::PAYLOAD])));
    }

    public function testOnlyWithSeveralRoutes()
    {
        config(['firewall.middleware.sqli.routes.only' => ['contact', 'search/*']]);

        $this->assertEquals(403, $this->runMiddleware(Sqli::class, $this->makeRequest('/contact', 'GET', ['q' => self::PAYLOAD])));
        $this->assertEquals(403, $this->runMiddleware(Sqli::class, $this->makeRequest('/search/items', 'GET', ['q' => self::PAYLOAD])));
        $this->assertEquals('next', $this->runMiddleware(Sqli::class, $this->makeRequest('/about', 'GET', ['q' => self::PAYLOAD])));
    }

    public function testExcept()
    {
        config(['firewall.middleware.sqli.routes.except' => ['admin/*', 'reports']]);

        $this->assertEquals('next', $this->runMiddleware(Sqli::class, $this->makeRequest('/admin/users', 'GET', ['q' => self::PAYLOAD])));
        $this->assertEquals('next', $this->runMiddleware(Sqli::class, $this->makeRequest('/reports', 'GET', ['q' => self::PAYLOAD])));
        $this->assertEquals(403, $this->runMiddleware(Sqli::class, $this->makeRequest('/contact', 'GET', ['q' => self::PAYLOAD])));
    }

    public function testMissingKeysDoNotSkip()
    {
        config(['firewall.middleware.sqli.routes' => ['except' => ['admin/*']]]);

        $this->assertEquals(403, $this->runMiddleware(Sqli::class, $this->makeRequest('/contact', 'GET', ['q' => self::PAYLOAD])));
    }
}
