namespace Kella.Core.Rules;

/// <summary>Counts hits against each key's latest event time, including late hits still in that window.</summary>
public sealed class SlidingWindowCounter(TimeSpan window, int maxKeys = 4096, int maxHitsPerKey = 4096)
{
    private sealed class Window(DateTimeOffset at, LinkedListNode<string> node)
    {
        public DateTimeOffset Latest { get; set; } = at;
        public LinkedListNode<string> Node { get; } = node;
        public PriorityQueue<DateTimeOffset, DateTimeOffset> Hits { get; } = new();
    }

    private readonly object _gate = new();
    private readonly Dictionary<string, Window> _windows = new(StringComparer.Ordinal);
    private readonly LinkedList<string> _recency = new();

    public int Add(string key, DateTimeOffset at) => Add(key, at, window);

    public int Add(string key, DateTimeOffset at, TimeSpan activeWindow)
    {
        lock (_gate)
        {
            if (!_windows.TryGetValue(key, out var state))
            {
                if (_windows.Count == maxKeys) Remove(_recency.First!.Value);
                state = new Window(at, _recency.AddLast(key));
                _windows.Add(key, state);
            }

            if (at > state.Latest) state.Latest = at;
            var cutoff = state.Latest - activeWindow;
            if (at < cutoff) return 0;

            while (state.Hits.TryPeek(out var oldest, out _) && oldest < cutoff)
                state.Hits.Dequeue();

            state.Hits.Enqueue(at, at);
            if (state.Hits.Count > maxHitsPerKey) state.Hits.Dequeue();
            _recency.Remove(state.Node);
            _recency.AddLast(state.Node);
            return state.Hits.Count;
        }
    }

    public int Count(string key, DateTimeOffset at)
    {
        lock (_gate)
        {
            if (!_windows.TryGetValue(key, out var state)) return 0;
            var cutoff = at - window;
            return state.Hits.UnorderedItems.Count(hit => hit.Element >= cutoff && hit.Element <= at);
        }
    }

    public void Reset(string key)
    {
        lock (_gate)
        {
            if (_windows.TryGetValue(key, out var state)) state.Hits.Clear();
        }
    }

    private void Remove(string key)
    {
        var state = _windows[key];
        _recency.Remove(state.Node);
        _windows.Remove(key);
    }
}
