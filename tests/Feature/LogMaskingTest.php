<?php

namespace Akaunting\Firewall\Tests\Feature;

use Akaunting\Firewall\Listeners\CheckLogin;
use Akaunting\Firewall\Middleware\Xss;
use Akaunting\Firewall\Models\Log;
use Akaunting\Firewall\Tests\TestCase;
use Illuminate\Auth\Events\Failed;

class LogMaskingTest extends TestCase
{
    public const XSS = '<script>alert(1)</script>';

    protected function attack(string $uri, array $parameters, array $server = []): Log
    {
        $request = $this->makeRequest($uri, 'POST', $parameters, $server);

        $this->assertEquals(403, $this->runMiddleware(Xss::class, $request));

        return Log::latest('id')->first();
    }

    public function testMasksSensitiveFields()
    {
        $log = $this->attack('/register', [
            'name' => self::XSS,
            'password' => 'hunter2',
            'password_confirmation' => 'hunter2',
            '_token' => 'csrf-value',
            'api_token' => 'api-value',
            'client_secret' => 'secret-value',
            'card_number' => '4111111111111111',
            'cvv' => '123',
        ]);

        foreach (['hunter2', 'csrf-value', 'api-value', 'secret-value', '4111111111111111', 'cvv=123'] as $secret) {
            $this->assertStringNotContainsString($secret, $log->request);
        }

        $this->assertStringContainsString('name=' . self::XSS, $log->request);
        $this->assertStringContainsString('password=******', $log->request);
    }

    public function testMasksNestedFieldsAndWholeArrays()
    {
        $log = $this->attack('/users', [
            'user' => ['name' => self::XSS, 'current_password' => 'hunter2'],
            'card' => ['number' => '4111111111111111', 'cvc' => '123'],
            'items' => [['secret' => 'nested-secret']],
        ]);

        $this->assertStringNotContainsString('hunter2', $log->request);
        $this->assertStringNotContainsString('nested-secret', $log->request);
        $this->assertStringContainsString('user[name]=' . self::XSS, $log->request);
    }

    public function testMasksQueryOfUrlAndReferrer()
    {
        $log = $this->attack('/reset?token=reset-value&page=2', ['name' => self::XSS], [
            'HTTP_REFERER' => 'https://example.com/back?api_token=ref-value&tab=1',
        ]);

        $this->assertStringNotContainsString('reset-value', $log->url);
        $this->assertStringContainsString('page=2', $log->url);
        $this->assertStringNotContainsString('ref-value', $log->referrer);
        $this->assertStringContainsString('tab=1', $log->referrer);
    }

    public function testMaskListIsConfigurable()
    {
        config(['firewall.log.mask' => ['user.phone', 'notes']]);

        $log = $this->attack('/users', [
            'user' => ['name' => self::XSS, 'phone' => '555-0100'],
            'company' => ['phone' => '555-0199'],
            'notes' => 'private',
        ]);

        $this->assertStringNotContainsString('555-0100', $log->request);
        $this->assertStringContainsString('555-0199', $log->request);
        $this->assertStringNotContainsString('private', $log->request);
    }

    public function testFailedLoginMasksPasswordWithoutChangingTheRequest()
    {
        config(['firewall.log.mask' => []]);

        $request = $this->makeRequest('/login', 'POST', ['email' => 'admin@example.com', 'password' => 'hunter2']);

        (new CheckLogin())->handle(new Failed('web', null, ['email' => 'admin@example.com', 'password' => 'hunter2']));

        $log = Log::where('middleware', 'login')->first();

        $this->assertStringNotContainsString('hunter2', $log->request);
        $this->assertStringContainsString('email=admin@example.com', $log->request);
        $this->assertSame('hunter2', $request->input('password'));
    }
}
