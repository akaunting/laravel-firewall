<?php

namespace Akaunting\Firewall\Notifications;

use Illuminate\Notifications\Notifiable as NotifiableTrait;
use Illuminate\Support\Str;

class Notifiable
{
    use NotifiableTrait;

    public function routeNotificationForMail()
    {
        return config('firewall.notifications.mail.to');
    }

    public function routeNotificationForSlack()
    {
        return config('firewall.notifications.slack.to');
    }

    /**
     * Get the route of a channel: mail and slack have their own methods, any
     * other channel takes the 'to' of its entry in the notifications config.
     *
     * @param  string  $driver
     * @param  \Illuminate\Notifications\Notification|null  $notification
     * @return mixed
     */
    public function routeNotificationFor($driver, $notification = null)
    {
        $method = 'routeNotificationFor' . Str::studly($driver);

        if (method_exists($this, $method)) {
            return $this->{$method}($notification);
        }

        $channels = ($notification instanceof AttackDetected)
            ? $notification->notifications
            : config('firewall.notifications', []);

        foreach ((array) $channels as $name => $settings) {
            if (! is_array($settings)) {
                continue;
            }

            if (($name === $driver) || (($settings['via'] ?? null) === $driver)) {
                return $settings['to'] ?? null;
            }
        }

        return null;
    }

    public function getKey()
    {
        return 1;
    }
}
