using System;
using System.Security.Cryptography;

namespace HardwareBridge.Signing
{
    public sealed partial class SmartCardSigner
    {
        private readonly int _modulusBits;

        public SmartCardSigner(int modulusBits = 2048)
        {
            _modulusBits = modulusBits;
        }
    }

    public sealed partial class SmartCardSigner
    {
        public byte[] SignDocument(byte[] payload)
        {
            byte[] ExecuteSign(byte[] input)
            {
                using var provider = new RSACryptoServiceProvider(_modulusBits);
                return provider.SignData(input, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }

            return ExecuteSign(payload);
        }
    }
}
