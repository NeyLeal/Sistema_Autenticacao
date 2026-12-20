using System.Text.Json;
using Identity.Contracts.Accounts;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Net.Http.Headers;

namespace Identity.Api.Accounts;

internal static class JsonBody
{
    public const int MaximumLength = 4096;

    private const int MaximumDepth = 8;
    private const string JsonMediaType = "application/json";

    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web) { MaxDepth = MaximumDepth };

    public static async Task<(T? Value, IResult? Refusal)> ReadAsync<T>(
        HttpContext context,
        int maximumLength = MaximumLength)
        where T : class
    {
        var request = context.Request;

        if (!IsJson(request.ContentType))
        {
            return (null, Results.StatusCode(StatusCodes.Status415UnsupportedMediaType));
        }

        if (request.ContentLength > maximumLength)
        {
            return (null, Results.StatusCode(StatusCodes.Status413PayloadTooLarge));
        }

        var limit = context.Features.Get<IHttpMaxRequestBodySizeFeature>();

        if (limit is { IsReadOnly: false })
        {
            limit.MaxRequestBodySize = maximumLength;
        }

        var buffer = new byte[maximumLength + 1];

        try
        {
            var length = await request.Body.ReadAtLeastAsync(
                buffer,
                buffer.Length,
                throwOnEndOfStream: false,
                context.RequestAborted);

            if (length > maximumLength)
            {
                return (null, Results.StatusCode(StatusCodes.Status413PayloadTooLarge));
            }

            var value = JsonSerializer.Deserialize<T>(buffer.AsSpan(0, length), Options);

            return value is null ? (null, InvalidBody()) : (value, null);
        }
        catch (BadHttpRequestException exception)
        {
            return (null, Results.StatusCode(exception.StatusCode));
        }
        catch (JsonException)
        {
            return (null, InvalidBody());
        }
    }

    private static bool IsJson(string? contentType) =>
        MediaTypeHeaderValue.TryParse(contentType, out var parsed)
        && parsed.MediaType.Equals(JsonMediaType, StringComparison.OrdinalIgnoreCase);

    private static IResult InvalidBody() => Problems.WithCodes(StatusCodes.Status400BadRequest, ProblemCodes.InvalidBody);
}
