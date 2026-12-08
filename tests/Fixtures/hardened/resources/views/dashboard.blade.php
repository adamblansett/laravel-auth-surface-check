{{-- Commented raw syntax should not be flagged: {!! $legacyHtml !!} --}}
<section>
    <h1>Welcome, {{ $user->name }}</h1>
    <p>{{ $user->bio }}</p>
</section>
