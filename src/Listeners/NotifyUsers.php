<?php

namespace Akaunting\Firewall\Listeners;

use Akaunting\Firewall\Events\AttackDetected as Event;
use Akaunting\Firewall\Notifications\AttackDetected;
use Akaunting\Firewall\Notifications\Notifiable;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\RateLimiter;
use Throwable;

class NotifyUsers
{
    /**
     * Handle the event.
     *
     * @param Event $event
     *
     * @return void
     */
    public function handle(Event $event)
    {
        try {
            if ($this->isThrottled($event->log)) {
                return;
            }

            (new Notifiable)->notify(new AttackDetected($event->log));
        } catch (Throwable $e) {
            report($e);
        }
    }

    /**
     * Whether this attack should not send a notification, so a flood of
     * requests does not turn into a flood of mails and messages.
     */
    protected function isThrottled($log): bool
    {
        $same_ip = (int) config('firewall.notifications_throttle.same_ip', 5 * 60);
        $per_minute = (int) config('firewall.notifications_throttle.per_minute', 10);

        // Once per IP and middleware in the period, the first one gets through
        if (($same_ip > 0) && ! Cache::add('firewall:notified:' . $log->middleware . ':' . $log->ip, true, $same_ip)) {
            return true;
        }

        if (($per_minute > 0) && RateLimiter::tooManyAttempts('firewall:notifications', $per_minute)) {
            return true;
        }

        if ($per_minute > 0) {
            RateLimiter::hit('firewall:notifications', 60);
        }

        return false;
    }
}
