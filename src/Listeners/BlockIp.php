<?php

namespace Akaunting\Firewall\Listeners;

use Akaunting\Firewall\Events\AttackDetected;
use Akaunting\Firewall\Events\IpBlocked;
use Akaunting\Firewall\Models\Ip;
use Akaunting\Firewall\Models\Log;
use Carbon\Carbon;

class BlockIp
{
    /**
     * Handle the event.
     *
     * @param AttackDetected $event
     *
     * @return void
     */
    public function handle(AttackDetected $event)
    {
        $settings = config('firewall.middleware.' . $event->log->middleware . '.auto_block');

        // Middleware without auto block settings never block
        if (empty($settings['attempts']) || empty($settings['frequency'])) {
            return;
        }

        $end = Carbon::now(config('app.timezone'));
        $start = $end->copy()->subSeconds($settings['frequency']);

        $log = config('firewall.models.log', Log::class);
        $count = $log::where('ip', $event->log->ip)
                    ->where('middleware', $event->log->middleware)
                    ->whereBetween('created_at', [$start, $end])
                    ->count();

        // At least, not exactly: parallel requests can skip past the exact count
        if ($count < $settings['attempts']) {
            return;
        }

        $ip = config('firewall.models.ip', Ip::class);

        if ($ip::blocked($event->log->ip)->exists()) {
            return;
        }

        $blocked = $ip::create([
            'ip' => $event->log->ip,
            'log_id' => $event->log->id,
        ]);

        event(new IpBlocked($blocked, $event->log));
    }
}
