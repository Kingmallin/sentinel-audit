<?php

namespace App\Policies;

use App\Models\Document;
use App\Models\User;

class DocumentPolicy
{
    public function update(User $user, Document $document): bool
    {
        return (bool) ($user->tenant_id = $document->tenant_id);
    }
}
