namespace Identity.Application.Email;

public sealed class EmailDeliveryException(string failure, int? statusCode)
    : Exception("Falha no envio de e-mail.")
{
    public string Failure { get; } = failure;

    public int? StatusCode { get; } = statusCode;
}
