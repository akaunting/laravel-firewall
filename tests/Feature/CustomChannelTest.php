<?php

namespace Akaunting\Firewall\Tests\Feature;

use Akaunting\Firewall\Notifications\AttackDetected;
use Akaunting\Firewall\Notifications\Notifiable;
use Akaunting\Firewall\Tests\TestCase;
use Illuminate\Notifications\Notification;

class CustomChannelTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        RecordingChannel::$sent = [];

        config([
            'app.url' => 'https://akaunting.test',
            'firewall.notifications.mail.enabled' => false,
            'firewall.notifications.slack.enabled' => false,
            'firewall.notifications.teams' => [
                'enabled' => true,
                'via' => RecordingChannel::class,
                'to' => 'https://teams.example/webhook',
                'queue' => 'alerts',
            ],
        ]);
    }

    protected function log(): object
    {
        return (object) [
            'middleware' => 'xss',
            'ip' => '203.0.113.9',
            'url' => 'https://akaunting.test/contact',
            'user_id' => 7,
        ];
    }

    public function testCustomChannelReceivesTheAttack()
    {
        (new Notifiable)->notify(new AttackDetected($this->log()));

        $this->assertCount(1, RecordingChannel::$sent);

        [$route, $data] = RecordingChannel::$sent[0];

        $this->assertSame('https://teams.example/webhook', $route);
        $this->assertSame('akaunting.test', $data['domain']);
        $this->assertSame('xss', $data['middleware']);
        $this->assertSame('203.0.113.9', $data['ip']);
        $this->assertSame('https://akaunting.test/contact', $data['url']);
        $this->assertSame(7, $data['user_id']);
        $this->assertStringContainsString('203.0.113.9', $data['message']);
    }

    public function testChannelsAndQueues()
    {
        config(['firewall.notifications.mail.enabled' => true]);

        $notification = new AttackDetected($this->log());

        $this->assertSame(['mail', RecordingChannel::class], $notification->via(null));
        $this->assertSame(['mail' => 'default', RecordingChannel::class => 'alerts'], $notification->viaQueues());
    }

    public function testDisabledChannelIsNotUsed()
    {
        config(['firewall.notifications.teams.enabled' => false]);

        (new Notifiable)->notify(new AttackDetected($this->log()));

        $this->assertSame([], RecordingChannel::$sent);
        $this->assertSame([], (new AttackDetected($this->log()))->via(null));
    }

    public function testBuiltInChannelCanBeNamedByVia()
    {
        config(['firewall.notifications.teams.via' => 'broadcast']);

        $this->assertSame(['broadcast'], (new AttackDetected($this->log()))->via(null));
    }

    public function testInvalidEntriesAreIgnored()
    {
        config([
            'firewall.notifications.broken' => true,
            'firewall.notifications.empty' => ['enabled' => true, 'via' => ''],
        ]);

        $notification = new AttackDetected($this->log());

        $this->assertSame([RecordingChannel::class], $notification->via(null));
        $this->assertSame([RecordingChannel::class => 'alerts'], $notification->viaQueues());
    }

    public function testMiddlewareCanHaveItsOwnChannels()
    {
        config(['firewall.middleware.xss.notifications' => [
            'ops' => ['enabled' => true, 'via' => RecordingChannel::class, 'to' => 'ops-room'],
        ]]);

        (new Notifiable)->notify(new AttackDetected($this->log()));

        $this->assertSame('ops-room', RecordingChannel::$sent[0][0]);
    }

    public function testMailAndSlackRoutesAreUnchanged()
    {
        config([
            'firewall.notifications.mail.to' => 'admin@akaunting.test',
            'firewall.notifications.slack.to' => 'https://hooks.slack.test/x',
        ]);

        $notifiable = new Notifiable;

        $this->assertSame('admin@akaunting.test', $notifiable->routeNotificationFor('mail'));
        $this->assertSame('https://hooks.slack.test/x', $notifiable->routeNotificationFor('slack'));
    }
}

class RecordingChannel
{
    public static array $sent = [];

    public function send($notifiable, Notification $notification): void
    {
        static::$sent[] = [
            $notifiable->routeNotificationFor(static::class, $notification),
            $notification->toArray($notifiable),
        ];
    }
}
