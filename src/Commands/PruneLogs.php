<?php

namespace Akaunting\Firewall\Commands;

use Akaunting\Firewall\Models\Ip;
use Akaunting\Firewall\Models\Log;
use Carbon\Carbon;
use Illuminate\Console\Command;

class PruneLogs extends Command
{
    protected $signature = 'firewall:prune {--days= : Days to keep, instead of the log.prune_after setting}';

    protected $description = 'Delete old firewall logs, except the ones of blocked ips';

    public function handle()
    {
        // Off for configs published before the setting existed, so an upgrade deletes nothing on its own
        $days = (int) ($this->option('days') ?? config('firewall.log.prune_after', 0));

        if ($days <= 0) {
            $this->info('Pruning is turned off.');

            return 0;
        }

        $log = config('firewall.models.log', Log::class);
        $ip = config('firewall.models.ip', Ip::class);

        $before = Carbon::now(config('app.timezone'))->subDays($days);

        // A blocked ip is unblocked by the period of the middleware in its log
        $kept = $ip::blocked()->whereNotNull('log_id')->pluck('log_id')->all();

        $total = 0;

        do {
            $ids = $log::withTrashed()
                ->where('created_at', '<', $before)
                ->whereNotIn('id', $kept)
                ->limit(1000)
                ->pluck('id')
                ->all();

            if (! empty($ids)) {
                $total += $log::withTrashed()->whereIn('id', $ids)->forceDelete();
            }
        } while (count($ids) === 1000);

        $this->info('Deleted ' . $total . ' firewall logs older than ' . $days . ' days.');

        return 0;
    }
}
