<?php

namespace Akaunting\Firewall\Tests;

use Akaunting\Firewall\Provider;
use Illuminate\Http\Request;
use Orchestra\Testbench\TestCase as BaseTestCase;

abstract class TestCase extends BaseTestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        $this->setUpDatabase();

        $this->setUpConfig();

        $this->artisan('vendor:publish', ['--tag' => 'firewall']);
        $this->artisan('migrate:refresh', ['--database' => 'testbench']);
    }

    protected function tearDown(): void
    {
        parent::tearDown();
    }

    protected function getPackageProviders($app)
    {
        return [
            Provider::class,
        ];
    }

    protected function setUpDatabase()
    {
        config(['database.default' => 'testbench']);

        config(['database.connections.testbench' => [
                'driver'   => 'sqlite',
                'database' => ':memory:',
                'prefix'   => '',
            ],
        ]);
    }

    protected function setUpConfig()
    {
        config(['firewall' => require __DIR__ . '/../src/Config/firewall.php']);

        config(['firewall.notifications.mail.enabled' => false]);
        config(['firewall.middleware.ip.methods' => ['all']]);
        config(['firewall.middleware.lfi.methods' => ['all']]);
        config(['firewall.middleware.rfi.methods' => ['all']]);
        config(['firewall.middleware.sqli.methods' => ['all']]);
        config(['firewall.middleware.xss.methods' => ['all']]);
    }

    public function getNextClosure()
    {
        return function () {
            return 'next';
        };
    }

    /**
     * Build a request, bind it to the app and return it.
     */
    public function makeRequest(string $uri = '/', string $method = 'GET', array $parameters = [], array $server = []): Request
    {
        $request = Request::create($uri, $method, $parameters, [], [], $server);

        $this->app->instance('request', $request);

        return $request;
    }

    /**
     * Run a middleware and return 'next' or the status code of its response.
     */
    public function runMiddleware(string $middleware, ?Request $request = null): string|int
    {
        $response = (new $middleware())->handle($request ?? $this->app->request, $this->getNextClosure());

        return ($response === 'next') ? $response : $response->getStatusCode();
    }
}
