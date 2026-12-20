<?php

namespace Akaunting\Firewall\Events;

class IpBlocked
{
    /**
     * The blocked IP record.
     */
    public $ip;

    /**
     * The log that got the IP blocked, null when it was blocked by hand.
     */
    public $log;

    /**
     * Create a new event instance.
     */
    public function __construct($ip, $log = null)
    {
        $this->ip = $ip;
        $this->log = $log;
    }
}
