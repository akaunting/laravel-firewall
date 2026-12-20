<?php

namespace Akaunting\Firewall\Commands;

use Akaunting\Firewall\Models\Ip;
use Illuminate\Console\Command;

class ListIps extends Command
{
    /**
     * The name and signature of the console command.
     *
     * @var string
     */
    protected $signature = 'firewall:list';

    /**
     * The console command description.
     *
     * @var string
     */
    protected $description = 'List the blocked IPs';

    /**
     * Execute the console command.
     */
    public function handle(): int
    {
        $model = config('firewall.models.ip', Ip::class);

        $rows = [];

        $model::with('log')->blocked()->orderBy('created_at')->each(function ($ip) use (&$rows) {
            $middleware = $ip->log->middleware ?? null;
            $period = $middleware ? config('firewall.middleware.' . $middleware . '.auto_block.period') : null;

            $rows[] = [
                $ip->ip,
                $middleware ?? 'manual',
                (string) $ip->created_at,
                $period ? (string) $ip->created_at->copy()->addSeconds($period) : 'firewall:unblockip ' . $ip->ip,
            ];
        });

        if (empty($rows)) {
            $this->info('No IP is blocked.');

            return self::SUCCESS;
        }

        $this->table(['IP', 'Middleware', 'Blocked at', 'Unblocked at'], $rows);

        return self::SUCCESS;
    }
}
