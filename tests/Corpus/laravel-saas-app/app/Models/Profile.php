<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\HtmlString;

class Profile extends Model
{
    protected $fillable = ['bio', 'user_id'];

    public function getBioHtmlAttribute(): HtmlString
    {
        return new HtmlString($this->bio);
    }

    public function scopeMatching($query, string $term)
    {
        return $query->whereRaw("bio LIKE '%$term%'");
    }
}
