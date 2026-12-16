<?php

return [

    'mail' => [

        'subject' => '🔥 Attaque possible sur :domain',
        'message' => 'Une attaque :middleware possible sur :domain a été détectée depuis l\'adresse IP :ip. URL concernée : :url',

    ],

    'slack' => [

        'message' => 'Une attaque possible sur :domain a été détectée.',

    ],

];
