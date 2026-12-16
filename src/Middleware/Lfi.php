<?php

namespace Akaunting\Firewall\Middleware;

use Akaunting\Firewall\Abstracts\Middleware;

class Lfi extends Middleware
{
    /**
     * Also match the values decoded, i.e. ..%2f
     */
    protected bool $normalize = true;
}
