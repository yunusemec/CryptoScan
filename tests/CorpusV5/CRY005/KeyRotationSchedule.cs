using System;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace Tailspin.Rotation.Schedules;

public interface ISystemClock
{
    DateTimeOffset UtcNow { get; }
}

public sealed record KeySlot(int Sequence, DateTimeOffset ActivatedAt, byte[] PublicKeyInfo);

public sealed class KeyRotationSchedule
{
    private readonly ISystemClock _clock;

    public KeyRotationSchedule(ISystemClock clock)
    {
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
    }

    public IEnumerable<KeySlot> GenerateUpcomingSlots(int count, TimeSpan interval)
    {
        DateTimeOffset start = _clock.UtcNow;
        for (int i = 0; i < count; i++)
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            yield return new KeySlot(i + 1, start + (interval * i), key.ExportSubjectPublicKeyInfo());
        }
    }
}
