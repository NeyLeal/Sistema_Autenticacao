using System.Threading.Channels;
using Identity.Application.Recovery;
using Identity.Infrastructure.Registrations;
using Microsoft.Extensions.Options;

namespace Identity.Infrastructure.Recovery;

public sealed class RecoveryInbox(IOptions<RegistrationOptions> options) : IRecoveryInbox
{
    private readonly Channel<RecoveryMail> _channel = Channel.CreateBounded<RecoveryMail>(
        new BoundedChannelOptions(options.Value.QueueCapacity) { FullMode = BoundedChannelFullMode.Wait });

    public int Count => _channel.Reader.Count;

    public bool TryEnqueue(RecoveryMail mail) => _channel.Writer.TryWrite(mail);

    public IAsyncEnumerable<RecoveryMail> ReadAllAsync(CancellationToken cancellationToken) =>
        _channel.Reader.ReadAllAsync(cancellationToken);
}
