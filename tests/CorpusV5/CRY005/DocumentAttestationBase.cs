using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace Tailspin.Compliance.Attestation;

public abstract class DocumentAttestationBase
{
    protected abstract RSA CreateSigner();

    public async Task<byte[]> AttestStreamAsync(Stream documentStream, CancellationToken cancellationToken)
    {
        using var buffer = new MemoryStream();
        await documentStream.CopyToAsync(buffer, cancellationToken).ConfigureAwait(false);
        byte[] content = buffer.ToArray();

        using RSA signer = CreateSigner();
        return signer.SignData(content, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
    }
}

public sealed class ProviderBackedAttestation : DocumentAttestationBase
{
    protected override RSA CreateSigner() => new RSACryptoServiceProvider(2048);
}
