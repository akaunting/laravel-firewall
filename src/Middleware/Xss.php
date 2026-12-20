<?php

namespace Akaunting\Firewall\Middleware;

use Akaunting\Firewall\Abstracts\Middleware;

class Xss extends Middleware
{
    /**
     * Also match the values decoded, i.e. java&#115;cript:
     */
    protected bool $normalize = true;
}
