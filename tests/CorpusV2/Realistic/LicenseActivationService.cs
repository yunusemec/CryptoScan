using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Contoso.Licensing.Activation;

public enum LicenseTier { Trial, Standard, Enterprise }

public sealed record LicenseClaims(string LicenseId, string Customer, LicenseTier Tier, DateOnly Expires, int Seats);

public sealed record ActivationResult(bool Success, string Reason, LicenseClaims Claims = null)
{
    public static ActivationResult Ok(LicenseClaims claims) => new(true, "activated", claims);
    public static ActivationResult Fail(string reason) => new(false, reason);
}

public interface IMachineIdentity
{
    IEnumerable<string> HardwareIdentifiers();
}

public interface IActivationStore
{
    bool TryGet(string licenseId, out IReadOnlyCollection<string> machines);
    void Save(string licenseId, IReadOnlyCollection<string> machines);
}

internal static class LicenseCodec
{
    public static (string Payload, byte[] Signature) Split(string licenseKey)
    {
        int dot = licenseKey.LastIndexOf('.');
        if (dot <= 0 || dot == licenseKey.Length - 1)
            throw new FormatException("License key must look like '<payload>.<signature>'.");
        return (licenseKey[..dot], Convert.FromBase64String(licenseKey[(dot + 1)..]));
    }

    public static LicenseClaims Decode(string payload)
    {
        string text = Encoding.UTF8.GetString(Convert.FromBase64String(payload));
        string[] f = text.Split('|');
        if (f.Length != 5)
            throw new FormatException("Unexpected claim count.");
        return new LicenseClaims(
            f[0],
            f[1],
            Enum.Parse<LicenseTier>(f[2], ignoreCase: true),
            DateOnly.ParseExact(f[3], "yyyy-MM-dd", CultureInfo.InvariantCulture),
            int.Parse(f[4], CultureInfo.InvariantCulture));
    }
}

public sealed class MachineBinding
{
    // EXPECT: CRY003
    private static readonly byte[] BindingKey = Encoding.ASCII.GetBytes("ctso-bind-7Q2k-2019");

    private readonly IMachineIdentity _identity;

    public MachineBinding(IMachineIdentity identity) => _identity = identity;

    public string CurrentMachineId()
    {
        string joined = string.Join(';', _identity.HardwareIdentifiers());
        // EXPECT: CRY001
        using var mac = new HMACSHA1(BindingKey);
        return Convert.ToHexString(mac.ComputeHash(Encoding.UTF8.GetBytes(joined)));
    }
}

public sealed class VendorSignatureVerifier : IDisposable
{
    private readonly RSA _vendorKey;

    public VendorSignatureVerifier(string vendorPublicKeyPem)
    {
        // EXPECT: CRY005
        _vendorKey = RSA.Create();
        _vendorKey.ImportFromPem(vendorPublicKeyPem);
    }

    public bool IsGenuine(string payload, byte[] signature) =>
        _vendorKey.VerifyData(Encoding.ASCII.GetBytes(payload), signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

    public void Dispose() => _vendorKey.Dispose();
}

public sealed class LicenseActivationService
{
    private readonly VendorSignatureVerifier _verifier;
    private readonly MachineBinding _binding;
    private readonly IActivationStore _store;
    private readonly TimeProvider _clock;

    public LicenseActivationService(VendorSignatureVerifier verifier, MachineBinding binding, IActivationStore store, TimeProvider clock = null)
    {
        _verifier = verifier;
        _binding = binding;
        _store = store;
        _clock = clock ?? TimeProvider.System;
    }

    public ActivationResult Activate(string licenseKey)
    {
        (string payload, byte[] signature) = LicenseCodec.Split(licenseKey.Trim());
        if (!_verifier.IsGenuine(payload, signature))
            return ActivationResult.Fail("signature mismatch");

        LicenseClaims claims = LicenseCodec.Decode(payload);
        DateOnly today = DateOnly.FromDateTime(_clock.GetUtcNow().UtcDateTime);
        if (claims.Expires < today)
            return ActivationResult.Fail($"expired on {claims.Expires:yyyy-MM-dd}");

        string machine = _binding.CurrentMachineId();
        var machines = _store.TryGet(claims.LicenseId, out var existing)
            ? new HashSet<string>(existing, StringComparer.Ordinal)
            : new HashSet<string>(StringComparer.Ordinal);

        if (!machines.Contains(machine) && machines.Count >= SeatLimit(claims))
            return ActivationResult.Fail("seat limit reached");

        machines.Add(machine);
        _store.Save(claims.LicenseId, machines);
        return ActivationResult.Ok(claims);
    }

    private static int SeatLimit(LicenseClaims claims) => claims.Tier switch
    {
        LicenseTier.Trial => 1,
        LicenseTier.Standard => Math.Max(1, claims.Seats),
        LicenseTier.Enterprise => int.MaxValue,
        _ => 0,
    };
}
