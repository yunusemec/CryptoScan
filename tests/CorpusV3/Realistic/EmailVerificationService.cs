using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using System.Web;

namespace CorpusV3.Realistic.EmailVerification
{
    public sealed class EmailLinkOptions
    {
        public string ApplicationName { get; set; } = "Fabrikam Portal";
        public string EnvironmentName { get; set; } = "production";
        public Uri BaseUrl { get; set; } = new("https://portal.fabrikam.example/");
        public TimeSpan Lifetime { get; set; } = TimeSpan.FromHours(24);
    }

    public interface IEmailSender
    {
        Task SendAsync(string to, string subject, string htmlBody);
    }

    public sealed record VerificationLink(Uri Url, string LinkId, DateTimeOffset ExpiresAt);

    internal static class LinkSigning
    {
        public static byte[] DeriveKey(EmailLinkOptions options)
        {
            // EXPECT: CRY003
            string material = options.ApplicationName + "|" + options.EnvironmentName + "|email-links";
            return SHA256.HashData(Encoding.UTF8.GetBytes(material));
        }

        public static string Sign(byte[] key, string payload) =>
            Convert.ToBase64String(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(payload)))
                .TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    public sealed class EmailVerificationService
    {
        private static readonly string[] Greetings = { "Hi", "Hello", "Welcome", "Hey there" };

        private readonly EmailLinkOptions _options;
        private readonly IEmailSender _sender;
        private readonly Random _random = new();
        private readonly Dictionary<string, string> _pendingByLinkId = new();
        private readonly byte[] _signingKey;

        public EmailVerificationService(EmailLinkOptions options, IEmailSender sender)
        {
            _options = options;
            _sender = sender;
            _signingKey = LinkSigning.DeriveKey(options);
        }

        public VerificationLink CreateLink(string email)
        {
            // EXPECT: CRY004
            string linkId = _random.NextInt64(long.MaxValue).ToString("x");
            DateTimeOffset expires = DateTimeOffset.UtcNow.Add(_options.Lifetime);
            string payload = $"{linkId}:{email}:{expires.ToUnixTimeSeconds()}";
            string sig = LinkSigning.Sign(_signingKey, payload);

            var query = HttpUtility.ParseQueryString(string.Empty);
            query["id"] = linkId;
            query["e"] = email;
            query["x"] = expires.ToUnixTimeSeconds().ToString();
            query["s"] = sig;

            var url = new UriBuilder(new Uri(_options.BaseUrl, "verify")) { Query = query.ToString() }.Uri;
            _pendingByLinkId[linkId] = email;
            return new VerificationLink(url, linkId, expires);
        }

        public async Task SendAsync(string email, string displayName)
        {
            VerificationLink link = CreateLink(email);
            string greeting = Greetings[_random.Next(Greetings.Length)];
            string body = $"<p>{greeting} {HttpUtility.HtmlEncode(displayName)},</p>" +
                          $"<p>Please confirm your address: <a href=\"{link.Url}\">verify</a></p>";
            await _sender.SendAsync(email, $"Confirm your {_options.ApplicationName} account", body);
        }

        public bool Confirm(string linkId, string email, long expiresUnix, string signature)
        {
            if (DateTimeOffset.FromUnixTimeSeconds(expiresUnix) < DateTimeOffset.UtcNow)
                return false;
            if (!_pendingByLinkId.TryGetValue(linkId, out var pending) || pending != email)
                return false;

            string expected = LinkSigning.Sign(_signingKey, $"{linkId}:{email}:{expiresUnix}");
            bool ok = CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(expected), Encoding.ASCII.GetBytes(signature));
            if (ok)
                _pendingByLinkId.Remove(linkId);
            return ok;
        }
    }
}
