<?php

namespace Akaunting\Firewall\Tests\Feature;

use Akaunting\Firewall\Middleware\Lfi;
use Akaunting\Firewall\Tests\TestCase;

class LfiTest extends TestCase
{
    public function testShouldAllow()
    {
        $this->assertEquals('next', (new Lfi())->handle($this->app->request, $this->getNextClosure()));
    }

    public function testShouldBlock()
    {
        $this->app->request->query->set('foo', '../../../../etc/passwd');

        $this->assertEquals('403', (new Lfi())->handle($this->app->request, $this->getNextClosure())->getStatusCode());
    }

    public function testShouldBlockDoubleEncodedTraversal()
    {
        // The framework decodes the query once, so %252f arrives as %2f
        $this->app->request->query->set('file', '..%2f..%2fetc%2fpasswd');

        $this->assertEquals(403, $this->runMiddleware(Lfi::class));
    }

    public function testShouldAllowEncodedText()
    {
        $this->app->request->query->set('file', 'report-2026%2Fq4.pdf');

        $this->assertEquals('next', $this->runMiddleware(Lfi::class));
    }
}
