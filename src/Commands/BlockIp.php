<?php

namespace Akaunting\Firewall\Commands;

use Akaunting\Firewall\Events\IpBlocked;
use Akaunting\Firewall\Models\Ip;
use Illuminate\Console\Command;

class BlockIp extends Command
{
    /**
     * The name and signature of the console command.
     *
     * @var string
     */
    protected $signature = 'firewall:block {ip : The IP to block}';

    /**
     * The console command description.
     *
     * @var string
     */
    protected $description = 'Block an IP until it is unblocked with firewall:unblockip';

    /**
     * Execute the console command.
     */
    public function handle(): int
    {
        $address = trim((string) $this->argument('ip'));

        if (! filter_var($address, FILTER_VALIDATE_IP)) {
            $this->error($address . ' is not a valid IP.');

            return self::FAILURE;
        }

        $model = config('firewall.models.ip', Ip::class);

        if ($model::blocked($address)->exists()) {
            $this->info($address . ' is already blocked.');

            return self::SUCCESS;
        }

        // No log: blocks by hand have no period, firewall:unblockip {ip} lifts them
        $ip = $model::create(['ip' => $address, 'log_id' => null]);

        event(new IpBlocked($ip));

        $this->info($address . ' is blocked.');

        return self::SUCCESS;
    }
}
