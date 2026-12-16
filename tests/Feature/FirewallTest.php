<?php

namespace Akaunting\Firewall\Tests\Feature;

use Akaunting\Firewall\Events\AttackDetected;
use Akaunting\Firewall\Firewall;
use Akaunting\Firewall\Middleware\Agent;
use Akaunting\Firewall\Middleware\Xss;
use Akaunting\Firewall\Models\Ip;
use Akaunting\Firewall\Models\Log;
use Akaunting\Firewall\Tests\TestCase;
use Illuminate\Support\Facades\Event;
use InvalidArgumentException;

class FirewallTest extends TestCase
{
    public function testMatchesXss()
    {
        $this->assertTrue(Firewall::matches('xss', '<script>alert(1)</script>'));
        $this->assertTrue(Firewall::matches('xss', 'Description <img src=x onerror=alert(1)>'));
        $this->assertFalse(Firewall::matches('xss', 'Smith & Co'));
        $this->assertFalse(Firewall::matches('xss', 'A < B and B > C'));
    }

    public function testDecodesWhenTheMiddlewareNormalizes()
    {
        $this->assertTrue(Firewall::matches('xss', '<a href="java&#115;cript:alert(1)">x</a>'));

        config(['firewall.middleware.xss.normalize' => false]);

        $this->assertFalse(Firewall::matches('xss', '<a href="java&#115;cript:alert(1)">x</a>'));
    }

    public function testDoesNotFailOpenOnInvalidUtf8()
    {
        $this->assertTrue(Firewall::matches('xss', "<svg/onload=alert(1)>\xff"));
    }

    public function testRespectsInputLists()
    {
        config(['firewall.middleware.xss.inputs.except' => ['body']]);

        $this->assertFalse(Firewall::matches('xss', '<script>x</script>', 'body'));
        $this->assertTrue(Firewall::matches('xss', '<script>x</script>', 'description'));

        config(['firewall.middleware.xss.inputs' => ['only' => ['name'], 'except' => []]]);

        $this->assertTrue(Firewall::matches('xss', '<script>x</script>', 'name'));
        $this->assertFalse(Firewall::matches('xss', '<script>x</script>', 'description'));
    }

    public function testChecksArraysByTheirKeys()
    {
        config(['firewall.middleware.xss.inputs.except' => ['body']]);

        $this->assertFalse(Firewall::matches('xss', ['body' => '<script>x</script>', 'name' => 'Acme']));
        $this->assertTrue(Firewall::matches('xss', ['items' => [['name' => '<script>x</script>']]]));
    }

    public function testScalarsAndEmptyValues()
    {
        $this->assertFalse(Firewall::matches('xss', 42));
        $this->assertFalse(Firewall::matches('xss', null));
        $this->assertFalse(Firewall::matches('xss', ''));
        $this->assertFalse(Firewall::matches('xss', new \stdClass()));
    }

    public function testOtherPatternMiddleware()
    {
        $this->assertTrue(Firewall::matches('sqli', "1' union select password from users--"));
        $this->assertTrue(Firewall::matches('lfi', '..%2f..%2fetc/passwd'));
        $this->assertTrue(Firewall::matches('php', 'php://filter/resource=index.php'));
        $this->assertTrue(Firewall::matches('rfi', 'http://203.0.113.5/shell.txt'));
        $this->assertFalse(Firewall::matches('rfi', 'https://example.com'));

        config(['firewall.middleware.swear.words' => ['darn']]);

        $this->assertTrue(Firewall::matches('swear', 'Oh darn it'));
    }

    public function testRfiAllowsTheGivenRequestsHost()
    {
        config(['firewall.middleware.rfi.strict' => true]);

        $request = $this->makeRequest('http://akaunting.test/');

        $this->assertFalse(Firewall::matches('rfi', 'https://akaunting.test/invoices/1', null, $request));
        $this->assertTrue(Firewall::matches('rfi', 'https://example.com', null, $request));
    }

    public function testAcceptsASubclass()
    {
        $this->assertTrue(Firewall::matches(CustomXss::class, '<script>x</script>'));
        $this->assertTrue(Firewall::matches('XSS', '<script>x</script>'));
    }

    public function testRefusesMiddlewareWithoutPatterns()
    {
        $this->expectException(InvalidArgumentException::class);

        Firewall::matches(Agent::class, 'x');
    }

    public function testRefusesUnknownMiddleware()
    {
        $this->expectException(InvalidArgumentException::class);

        Firewall::matches('nope', 'x');
    }

    public function testNothingIsLoggedOrBlocked()
    {
        Event::fake([AttackDetected::class]);

        foreach (range(1, 5) as $i) {
            Firewall::matches('xss', '<script>x</script>');
        }

        Event::assertNotDispatched(AttackDetected::class);
        $this->assertSame(0, Log::count());
        $this->assertSame(0, Ip::count());
    }
}

class CustomXss extends Xss
{
}
