using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace CorpusV3.Cry001.PartnerCallbackVerifierNs
{
    public interface IMacFactory
    {
        HMAC Create(byte[] key);
    }

    public sealed class MacFactory<TMac> : IMacFactory where TMac : HMAC, new()
    {
        public HMAC Create(byte[] key)
        {
            var mac = new TMac();
            mac.Key = key;
            return mac;
        }
    }

    public sealed class PartnerCallbackVerifier
    {
        private readonly IReadOnlyDictionary<string, IMacFactory> _byPartner;
        private readonly Func<string, byte[]> _secretLookup;

        public PartnerCallbackVerifier(Func<string, byte[]> secretLookup)
        {
            _secretLookup = secretLookup;
            _byPartner = new Dictionary<string, IMacFactory>
            {
                ["acme"] = new MacFactory<HMACSHA256>(),
                // older partners still sign callbacks the way their 2014 SDK did
                // EXPECT: CRY001
                ["globex"] = new MacFactory<HMACSHA1>(),
                ["initech"] = new MacFactory<HMACSHA512>(),
            };
        }

        public bool Verify(string partner, string body, string signatureHex)
        {
            if (!_byPartner.TryGetValue(partner, out var factory))
                return false;

            using HMAC mac = factory.Create(_secretLookup(partner));
            byte[] expected = mac.ComputeHash(Encoding.UTF8.GetBytes(body));
            byte[] provided = Convert.FromHexString(signatureHex);
            return CryptographicOperations.FixedTimeEquals(expected, provided);
        }
    }
}
