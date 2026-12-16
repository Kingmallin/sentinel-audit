<?php

use Illuminate\Support\Facades\Broadcast;

Broadcast::channel('tenant.{tenantId}', fn ($user, int $tenantId) => $user !== null);
