namespace Identity.Application.Limits;

public sealed class BoundedWindowCounter(int permits, TimeSpan window, int capacity, TimeProvider clock)
{
    private readonly Lock _gate = new();
    private readonly Dictionary<string, Partition> _partitions = new(StringComparer.Ordinal);
    private readonly Queue<string> _byAge = new();

    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _partitions.Count;
            }
        }
    }

    public bool TryAcquire(string key)
    {
        lock (_gate)
        {
            var now = clock.GetUtcNow();
            DiscardExpired(now);

            if (!_partitions.TryGetValue(key, out var partition))
            {
                if (_partitions.Count >= capacity)
                {
                    _partitions.Remove(_byAge.Dequeue());
                }

                partition = new Partition(now + window);
                _partitions.Add(key, partition);
                _byAge.Enqueue(key);
            }

            if (partition.Used >= permits)
            {
                return false;
            }

            partition.Used++;
            return true;
        }
    }

    private void DiscardExpired(DateTimeOffset now)
    {
        while (_byAge.TryPeek(out var oldest) && _partitions[oldest].EndsAt <= now)
        {
            _partitions.Remove(_byAge.Dequeue());
        }
    }

    private sealed class Partition(DateTimeOffset endsAt)
    {
        public DateTimeOffset EndsAt { get; } = endsAt;

        public int Used { get; set; }
    }
}
