using System.Threading.Channels;
using Identity.Application.Registrations;
using Microsoft.Extensions.Options;

namespace Identity.Infrastructure.Registrations;

public sealed class RegistrationInbox(IOptions<RegistrationOptions> options) : IRegistrationInbox
{
    private readonly Channel<string> _channel = Channel.CreateBounded<string>(
        new BoundedChannelOptions(options.Value.QueueCapacity) { FullMode = BoundedChannelFullMode.Wait });

    public int Count => _channel.Reader.Count;

    public bool TryEnqueue(string email) => _channel.Writer.TryWrite(email);

    public IAsyncEnumerable<string> ReadAllAsync(CancellationToken cancellationToken) =>
        _channel.Reader.ReadAllAsync(cancellationToken);
}
