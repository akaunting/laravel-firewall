<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * Auto block counts the recent logs of an ip and middleware on every
     * attack, and pruning looks them up by date.
     */
    public function up()
    {
        Schema::table('firewall_logs', function (Blueprint $table) {
            $table->index(['ip', 'middleware', 'created_at'], 'firewall_logs_ip_middleware_created_at_index');
            $table->index('created_at', 'firewall_logs_created_at_index');
        });
    }

    public function down()
    {
        Schema::table('firewall_logs', function (Blueprint $table) {
            $table->dropIndex('firewall_logs_ip_middleware_created_at_index');
            $table->dropIndex('firewall_logs_created_at_index');
        });
    }
};
