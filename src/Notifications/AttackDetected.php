<?php

namespace Akaunting\Firewall\Notifications;

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Notifications\Notification;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Messages\SlackMessage;

class AttackDetected extends Notification implements ShouldQueue
{
    use Queueable;

    /**
     * The log model.
     *
     * @var object
     */
    public $log;

    /**
     * The notification config.
     */
    public array $notifications;

    /**
     * Create a notification instance.
     *
     * @param  object  $log
     */
    public function __construct($log)
    {
        $this->log = $log;
        $this->notifications = config('firewall.middleware.' . $log->middleware . '.notifications', config('firewall.notifications'));
    }

    /**
     * Get the notification's channels.
     *
     * @param  mixed  $notifiable
     * @return array|string
     */
    public function via($notifiable)
    {
        return array_keys($this->channels());
    }

    /**
     * Get the notification's queues, keyed by channel.
     */
    public function viaQueues(): array
    {
        return array_map(fn ($settings) => $settings['queue'] ?? 'default', $this->channels());
    }

    /**
     * The enabled channels and their settings, keyed by channel.
     *
     * An entry is sent through the channel named by its 'via', i.e. a class
     * of your own, or through the channel of its key, i.e. mail and slack.
     */
    public function channels(): array
    {
        $channels = [];

        foreach ((array) $this->notifications as $name => $settings) {
            if (! is_array($settings) || empty($settings['enabled'])) {
                continue;
            }

            $channel = array_key_exists('via', $settings) ? $settings['via'] : $name;

            if (! is_string($channel) || ($channel === '')) {
                continue;
            }

            $channels[$channel] = $settings;
        }

        return $channels;
    }

    /**
     * Build the mail representation of the notification.
     *
     * @param  mixed  $notifiable
     * @return \Illuminate\Notifications\Messages\MailMessage
     */
    public function toMail($notifiable)
    {
        $domain = $this->domain();

        $subject = trans('firewall::notifications.mail.subject', [
            'domain' => $domain,
        ]);

        $message = trans('firewall::notifications.mail.message', [
            'domain' => $domain,
            'middleware' => ucfirst($this->log->middleware),
            'ip' => $this->log->ip,
            'url' => $this->log->url,
        ]);

        return (new MailMessage)
            ->from($this->notifications['mail']['from'], $this->notifications['mail']['name'])
            ->subject($subject)
            ->line($message);
    }

    /**
     * Get the Slack representation of the notification.
     *
     * @param  mixed  $notifiable
     * @return SlackMessage
     */
    public function toSlack($notifiable)
    {
        $message = trans('firewall::notifications.slack.message', [
            'domain' => $this->domain(),
        ]);

        return (new SlackMessage)
            ->error()
            ->from($this->notifications['slack']['from'], $this->notifications['slack']['emoji'])
            ->to($this->notifications['slack']['channel'])
            ->content($message)
            ->attachment(function ($attachment) {
                $attachment->fields([
                    'IP' => $this->log->ip,
                    'Type' => ucfirst($this->log->middleware),
                    'User ID' => $this->log->user_id,
                    'URL' => $this->log->url,
                ]);
            });
    }

    /**
     * Get the array representation of the notification, for channels of your own.
     *
     * @param  mixed  $notifiable
     */
    public function toArray($notifiable): array
    {
        $domain = $this->domain();

        return [
            'domain' => $domain,
            'middleware' => $this->log->middleware,
            'ip' => $this->log->ip,
            'url' => $this->log->url,
            'user_id' => $this->log->user_id ?? null,
            'message' => trans('firewall::notifications.mail.message', [
                'domain' => $domain,
                'middleware' => ucfirst($this->log->middleware),
                'ip' => $this->log->ip,
                'url' => $this->log->url,
            ]),
        ];
    }

    /**
     * The domain the notification is about.
     *
     * Taken from the app url: the Host header is sent by the attacker, and
     * a queued notification has no request of its own.
     */
    protected function domain(): string
    {
        if ($host = parse_url((string) config('app.url'), PHP_URL_HOST)) {
            return $host;
        }

        return request()->getHttpHost();
    }
}
