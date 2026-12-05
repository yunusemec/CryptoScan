// EXPECT: NONE
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace CorpusV3.Realistic.HealthRecords
{
    public sealed record Observation(string Code, string Display, decimal Value, string Unit, DateTime Taken);

    public sealed record PatientRecord(string PatientId, string FullName, DateOnly BirthDate, IReadOnlyList<Observation> Observations);

    public interface IPatientRepository
    {
        IAsyncEnumerable<PatientRecord> StreamAsync(string clinicId, CancellationToken ct);
    }

    public sealed class ExportOptions
    {
        public int Pbkdf2Iterations { get; init; } = 600_000;
        public bool IncludeObservations { get; init; } = true;
        public int MaxRecordsPerFile { get; init; } = 5_000;
    }

    /// <summary>Envelope written to disk: [magic][salt][nonce][tag][ciphertext].</summary>
    internal static class ExportEnvelope
    {
        public static ReadOnlySpan<byte> Magic => "HREXv2"u8;
        public const int SaltSize = 16;
        public const int NonceSize = 12;
        public const int TagSize = 16;

        public static void Write(Stream output, string passphrase, int iterations, ReadOnlySpan<byte> plaintext)
        {
            Span<byte> salt = stackalloc byte[SaltSize];
            Span<byte> nonce = stackalloc byte[NonceSize];
            Span<byte> tag = stackalloc byte[TagSize];
            RandomNumberGenerator.Fill(salt);
            RandomNumberGenerator.Fill(nonce);

            byte[] key = Rfc2898DeriveBytes.Pbkdf2(
                Encoding.UTF8.GetBytes(passphrase), salt, iterations, HashAlgorithmName.SHA256, 32);
            byte[] cipher = new byte[plaintext.Length];
            try
            {
                using var gcm = new AesGcm(key, TagSize);
                gcm.Encrypt(nonce, plaintext, cipher, tag, Magic);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }

            output.Write(Magic);
            output.Write(salt);
            output.Write(nonce);
            output.Write(tag);
            output.Write(cipher);
        }
    }

    public sealed class HealthRecordExporter
    {
        private static readonly JsonSerializerOptions Json = new() { WriteIndented = false };

        private readonly IPatientRepository _repository;
        private readonly ExportOptions _options;

        public HealthRecordExporter(IPatientRepository repository, ExportOptions options)
        {
            _repository = repository;
            _options = options;
        }

        public async Task<IReadOnlyList<string>> ExportAsync(
            string clinicId, string directory, string passphrase, CancellationToken ct = default)
        {
            if (passphrase.Length < 12)
                throw new ArgumentException("Export passphrase must be at least 12 characters.", nameof(passphrase));

            var files = new List<string>();
            var batch = new List<object>(_options.MaxRecordsPerFile);

            await foreach (PatientRecord record in _repository.StreamAsync(clinicId, ct).ConfigureAwait(false))
            {
                batch.Add(Project(record));
                if (batch.Count == _options.MaxRecordsPerFile)
                    files.Add(Flush(directory, clinicId, files.Count, batch, passphrase));
            }

            if (batch.Count > 0)
                files.Add(Flush(directory, clinicId, files.Count, batch, passphrase));
            return files;
        }

        private object Project(PatientRecord r) => _options.IncludeObservations
            ? new { r.PatientId, r.FullName, r.BirthDate, Observations = Normalize(r.Observations).ToList() }
            : new { r.PatientId, r.FullName, r.BirthDate, Observations = new List<Observation>() };

        private static IEnumerable<Observation> Normalize(IEnumerable<Observation> observations)
        {
            foreach (var o in observations.OrderBy(o => o.Taken))
                yield return o with { Unit = o.Unit.Trim().ToLowerInvariant() };
        }

        private string Flush(string directory, string clinicId, int index, List<object> batch, string passphrase)
        {
            string path = Path.Combine(directory, $"{clinicId}-{index:D3}.hrex");
            byte[] json = JsonSerializer.SerializeToUtf8Bytes(batch, Json);
            using (var fs = File.Create(path))
                ExportEnvelope.Write(fs, passphrase, _options.Pbkdf2Iterations, json);
            CryptographicOperations.ZeroMemory(json);
            batch.Clear();
            return path;
        }
    }
}
