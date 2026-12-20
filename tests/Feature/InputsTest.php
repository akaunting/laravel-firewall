<?php

namespace Akaunting\Firewall\Tests\Feature;

use Akaunting\Firewall\Firewall;
use Akaunting\Firewall\Middleware\Php;
use Akaunting\Firewall\Middleware\Sqli;
use Akaunting\Firewall\Middleware\Xss;
use Akaunting\Firewall\Tests\TestCase;

class InputsTest extends TestCase
{
    public const XSS = '<script>alert(1)</script>';

    protected function xss(array $query): string|int
    {
        return $this->runMiddleware(Xss::class, $this->makeRequest('/', 'GET', $query));
    }

    public function testKeysAreChecked()
    {
        $this->assertEquals(403, $this->xss([self::XSS => 'x']));
        $this->assertEquals(403, $this->xss(['user' => [self::XSS => 'x']]));
        $this->assertEquals('next', $this->xss(['user' => ['name' => 'Acme', 'tags' => ['a', 'b']]]));
    }

    public function testKeysCanBeLeftOut()
    {
        config(['firewall.middleware.xss.inputs.keys' => false]);

        $this->assertEquals('next', $this->xss([self::XSS => 'x']));
    }

    public function testSqliLeavesKeysOutByDefault()
    {
        $request = $this->makeRequest('/', 'GET', ['search-from-date' => '2026-01-01']);

        $this->assertEquals('next', $this->runMiddleware(Sqli::class, $request));
    }

    public function testExceptLeafNameStillCoversNestedFields()
    {
        config(['firewall.middleware.xss.inputs.except' => ['bio']]);

        $this->assertEquals('next', $this->xss(['user' => ['bio' => self::XSS]]));
        $this->assertEquals(403, $this->xss(['user' => ['name' => self::XSS]]));
    }

    public function testExceptParentCoversChildren()
    {
        config(['firewall.middleware.xss.inputs.except' => ['user']]);

        $this->assertEquals('next', $this->xss(['user' => ['bio' => self::XSS, 'links' => [self::XSS]]]));
        $this->assertEquals(403, $this->xss(['company' => ['bio' => self::XSS]]));
    }

    public function testExceptDotPath()
    {
        config(['firewall.middleware.xss.inputs.except' => ['user.bio']]);

        $this->assertEquals('next', $this->xss(['user' => ['bio' => self::XSS]]));
        $this->assertEquals(403, $this->xss(['company' => ['bio' => self::XSS]]));
    }

    public function testExceptWildcardPath()
    {
        config(['firewall.middleware.xss.inputs.except' => ['items.*.description']]);

        $this->assertEquals('next', $this->xss(['items' => [['description' => self::XSS], ['description' => self::XSS]]]));
        $this->assertEquals(403, $this->xss(['items' => [['name' => self::XSS]]]));
    }

    public function testOnlyLeafName()
    {
        config(['firewall.middleware.xss.inputs.only' => ['name']]);

        $this->assertEquals(403, $this->xss(['data' => ['name' => self::XSS]]));
        $this->assertEquals('next', $this->xss(['data' => ['bio' => self::XSS]]));
    }

    public function testOnlyParentCoversChildren()
    {
        config(['firewall.middleware.xss.inputs.only' => ['user']]);

        $this->assertEquals(403, $this->xss(['user' => ['bio' => self::XSS]]));
        $this->assertEquals('next', $this->xss(['company' => ['bio' => self::XSS]]));
    }

    public function testExceptedKeyIsNotCheckedEither()
    {
        config(['firewall.middleware.xss.inputs.except' => ['user']]);

        $this->assertEquals('next', $this->xss(['user' => [self::XSS => 'x']]));
    }

    public function testPhpFollowsTheSameLists()
    {
        config(['firewall.middleware.php.inputs.except' => ['attachment']]);

        $this->assertEquals('next', $this->runMiddleware(Php::class, $this->makeRequest('/', 'GET', ['attachment' => ['path' => 'phar://x.jpg']])));
        $this->assertEquals(403, $this->runMiddleware(Php::class, $this->makeRequest('/', 'GET', ['file' => ['path' => 'phar://x.jpg']])));
    }

    public function testFirewallMatchesUsesFieldAsParent()
    {
        config(['firewall.middleware.xss.inputs.except' => ['user']]);

        $this->assertFalse(Firewall::matches('xss', ['bio' => self::XSS], 'user'));
        $this->assertTrue(Firewall::matches('xss', ['bio' => self::XSS], 'company'));
    }
}
