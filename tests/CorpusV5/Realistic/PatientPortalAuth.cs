using System;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Healthcare.Portal.Identity;

public sealed record PatientProfile(
    string PatientId,
    string Email,
    string PhoneNumber,
    byte[] Block,
    byte[] PasswordDigest);

public sealed record MfaChallengeEntry(
    string PatientId,
    string Code,
    DateTimeOffset ExpiresAt);

public interface ISmsTransport
{
    Task SendMessageAsync(string phoneNumber, string body, CancellationToken cancellationToken);
}

public sealed class PortalAuthOptions
{
    public int DerivationIterations { get; init; } = 120_000;
    public TimeSpan ChallengeLifetime { get; init; } = TimeSpan.FromMinutes(5);
}

public sealed class PatientPortalAuthService
{
    private readonly ISmsTransport _smsTransport;
    private readonly PortalAuthOptions _options;
    private readonly Random _entropy = new();
    private readonly ConcurrentDictionary<string, PatientProfile> _patients = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, MfaChallengeEntry> _pendingChallenges = new();

    public PatientPortalAuthService(ISmsTransport smsTransport, PortalAuthOptions options)
    {
        _smsTransport = smsTransport ?? throw new ArgumentNullException(nameof(smsTransport));
        _options = options ?? throw new ArgumentNullException(nameof(options));
    }

    public PatientProfile EnrollPatient(string patientId, string email, string phoneNumber, string password)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(patientId);
        ArgumentException.ThrowIfNullOrWhiteSpace(password);

        byte[] rawBlock = new byte[16];
        _entropy.NextBytes(rawBlock);

        byte[] derived = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(password),
            rawBlock,
            _options.DerivationIterations,
            HashAlgorithmName.SHA1,
            20);

        var profile = new PatientProfile(patientId, email, phoneNumber, rawBlock, derived);
        _patients[email] = profile;
        return profile;
    }

    public async Task<MfaChallengeEntry> BeginLoginChallengeAsync(
        string email,
        CancellationToken cancellationToken)
    {
        if (!_patients.TryGetValue(email, out PatientProfile? profile))
        {
            throw new InvalidOperationException("Patient account not found.");
        }

        int digits = Random.Shared.Next(100_000, 1_000_000);
        string code = digits.ToString("D6");
        var entry = new MfaChallengeEntry(
            profile.PatientId,
            code,
            DateTimeOffset.UtcNow + _options.ChallengeLifetime);

        _pendingChallenges[profile.PatientId] = entry;
        await _smsTransport
            .SendMessageAsync(profile.PhoneNumber, $"Portal login verification code: {code}", cancellationToken)
            .ConfigureAwait(false);

        return entry;
    }

    public bool CompleteLoginChallenge(string patientId, string submittedCode)
    {
        if (!_pendingChallenges.TryGetValue(patientId, out MfaChallengeEntry? entry))
        {
            return false;
        }

        if (DateTimeOffset.UtcNow > entry.ExpiresAt)
        {
            _pendingChallenges.TryRemove(patientId, out _);
            return false;
        }

        byte[] left = Encoding.UTF8.GetBytes(entry.Code);
        byte[] right = Encoding.UTF8.GetBytes(submittedCode);
        if (left.Length != right.Length || !CryptographicOperations.FixedTimeEquals(left, right))
        {
            return false;
        }

        _pendingChallenges.TryRemove(patientId, out _);
        return true;
    }
}
