<?php

namespace Akaunting\Firewall\Tests\Feature;

use Akaunting\Firewall\Notifications\AttackDetected;
use Akaunting\Firewall\Tests\TestCase;

class NotificationTest extends TestCase
{
    protected function notification(): AttackDetected
    {
        $log = (object) [
            'middleware' => 'xss',
            'ip' => '203.0.113.9',
            'url' => 'https://akaunting.test/contact',
            'user_id' => 0,
        ];

        return new AttackDetected($log);
    }

    public function testMailUsesTheAppUrlNotTheHostHeader()
    {
        config(['app.url' => 'https://akaunting.test']);

        $this->makeRequest('/', 'GET', [], ['HTTP_HOST' => 'evil.example']);

        $mail = $this->notification()->toMail(null);

        $this->assertStringContainsString('akaunting.test', $mail->subject);
        $this->assertStringNotContainsString('evil.example', $mail->subject);
        $this->assertStringNotContainsString('evil.example', implode(' ', $mail->introLines));
    }

    public function testSlackUsesTheAppUrlNotTheHostHeader()
    {
        if (! class_exists(\Illuminate\Notifications\Messages\SlackMessage::class)) {
            $this->markTestSkipped('laravel/slack-notification-channel is not installed');
        }

        config(['app.url' => 'https://akaunting.test']);

        $this->makeRequest('/', 'GET', [], ['HTTP_HOST' => 'evil.example']);

        $slack = $this->notification()->toSlack(null);

        $this->assertStringContainsString('akaunting.test', $slack->content);
        $this->assertStringNotContainsString('evil.example', $slack->content);
    }

    public function testFallsBackToTheRequestHostWithoutAppUrl()
    {
        config(['app.url' => null]);

        $this->makeRequest('/', 'GET', [], ['HTTP_HOST' => 'shop.example']);

        $this->assertStringContainsString('shop.example', $this->notification()->toMail(null)->subject);
    }
}
