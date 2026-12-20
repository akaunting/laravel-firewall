<?php

namespace Akaunting\Firewall\Commands;

use Akaunting\Firewall\Models\Ip;
use Carbon\Carbon;
use Illuminate\Console\Command;

class UnblockIp extends Command
{
    /**
     * The name and signature of the console command.
     *
     * @var string
     */
    protected $signature = 'firewall:unblockip {ip? : Unblock this IP now, instead of the ones whose block period is over}';

    /**
     * The console command description.
     *
     * @var string
     */
    protected $description = 'Unblock ips based on their block period';

    /**
     * Create a new command instance.
     */
    public function __construct()
    {
        parent::__construct();
    }

    /**
     * Execute the console command.
     *
     * @return mixed
     */
    public function handle()
    {
        if ($address = $this->argument('ip')) {
            return $this->unblock(trim((string) $address));
        }

        $now = Carbon::now(config('app.timezone'));

        $ip = config('firewall.models.ip', Ip::class);
        $ip::with('log')->blocked()->each(function ($ip) use ($now) {
            if (empty($ip->log)) {
                return;
            }

            $period = config('firewall.middleware.' . $ip->log->middleware . '.auto_block.period');

            if ($ip->created_at->addSeconds($period) > $now) {
                return;
            }

            $ip->logs()->delete();
            $ip->delete();
        });
    }

    /**
     * Unblock an IP now, whatever its block period.
     */
    protected function unblock(string $address): int
    {
        $model = config('firewall.models.ip', Ip::class);

        $ips = $model::blocked($address)->get();

        if ($ips->isEmpty()) {
            $this->error($address . ' is not blocked.');

            return self::FAILURE;
        }

        foreach ($ips as $ip) {
            $ip->logs()->delete();
            $ip->delete();
        }

        $this->info($address . ' is unblocked.');

        return self::SUCCESS;
    }
}
