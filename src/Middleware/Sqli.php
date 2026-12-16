<?php

namespace Akaunting\Firewall\Middleware;

use Akaunting\Firewall\Abstracts\Middleware;

class Sqli extends Middleware
{
    /**
     * Field names such as "search-from-date" would match the broad patterns.
     */
    protected bool $inspectKeys = false;
}
