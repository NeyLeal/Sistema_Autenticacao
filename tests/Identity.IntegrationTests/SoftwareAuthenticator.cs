using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;

namespace Identity.IntegrationTests;

internal sealed class SoftwareAuthenticator : IDisposable
{
    private const byte UserPresentAndVerified = 0x05;
    private const byte AttestedData = 0x40;

    private static readonly string[] InternalTransport = ["internal"];

    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly byte[] _credentialId = RandomNumberGenerator.GetBytes(32);
    private string _userHandle = string.Empty;
    private uint _counter;

    public string CredentialId => Base64UrlTextEncoder.Encode(_credentialId);

    public object Register(JsonElement ceremony, string origin = ApiFactory.PublicOrigin)
    {
        var options = ceremony.GetProperty("opcoes");
        _userHandle = options.GetProperty("user").GetProperty("id").GetString()!;
        var relyingParty = options.GetProperty("rp").GetProperty("id").GetString()!;
        var point = _key.ExportParameters(false).Q;
        var length = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(length, (ushort)_credentialId.Length);
        byte[] publicKey =
        [
            0xA5,
            0x01, 0x02,
            0x03, 0x26,
            0x20, 0x01,
            0x21, .. Bytes(point.X!),
            0x22, .. Bytes(point.Y!)
        ];
        byte[] data =
        [
            .. Header(relyingParty, UserPresentAndVerified | AttestedData),
            .. new byte[16],
            .. length,
            .. _credentialId,
            .. publicKey
        ];
        byte[] attestation =
        [
            0xA3,
            .. Text("fmt"), .. Text("none"),
            .. Text("attStmt"), 0xA0,
            .. Text("authData"), .. Bytes(data)
        ];

        return Credential(new
        {
            clientDataJSON = Base64UrlTextEncoder.Encode(ClientData("webauthn.create", options, origin)),
            attestationObject = Base64UrlTextEncoder.Encode(attestation),
            transports = InternalTransport
        });
    }

    public object SignIn(
        JsonElement ceremony,
        string origin = ApiFactory.PublicOrigin,
        byte flags = UserPresentAndVerified,
        bool forged = false,
        string? otherRelyingParty = null,
        string? otherUserHandle = null)
    {
        var options = ceremony.GetProperty("opcoes");
        var relyingParty = otherRelyingParty ?? options.GetProperty("rpId").GetString()!;
        var clientData = ClientData("webauthn.get", options, origin);
        var data = Header(relyingParty, flags);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var signature = (forged ? other : _key).SignData(
            [.. data, .. SHA256.HashData(clientData)],
            HashAlgorithmName.SHA256,
            DSASignatureFormat.Rfc3279DerSequence);

        return Credential(new
        {
            clientDataJSON = Base64UrlTextEncoder.Encode(clientData),
            authenticatorData = Base64UrlTextEncoder.Encode(data),
            signature = Base64UrlTextEncoder.Encode(signature),
            userHandle = otherUserHandle ?? _userHandle
        });
    }

    public void Dispose() => _key.Dispose();

    private object Credential(object response) => new
    {
        id = CredentialId,
        rawId = CredentialId,
        type = "public-key",
        clientExtensionResults = new { },
        response
    };

    private byte[] Header(string relyingParty, int flags)
    {
        var counter = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(counter, ++_counter);

        return [.. SHA256.HashData(Encoding.UTF8.GetBytes(relyingParty)), (byte)flags, .. counter];
    }

    private static byte[] ClientData(string type, JsonElement options, string origin) =>
        JsonSerializer.SerializeToUtf8Bytes(new
        {
            type,
            challenge = options.GetProperty("challenge").GetString(),
            origin,
            crossOrigin = false
        });

    private static byte[] Text(string value) => [(byte)(0x60 + value.Length), .. Encoding.ASCII.GetBytes(value)];

    private static byte[] Bytes(byte[] value) => value.Length switch
    {
        < 24 => [(byte)(0x40 + value.Length), .. value],
        < 256 => [0x58, (byte)value.Length, .. value],
        _ => [0x59, (byte)(value.Length >> 8), (byte)value.Length, .. value]
    };
}
