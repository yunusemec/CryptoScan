using System;
using System.Security.Cryptography;
using System.Text;

namespace Contoso.Orders.Signing;

public sealed class OrderSigner
{
    private const string SigningSecret = "ord-hmac-v2-948271-prod-sign";

    public byte[] SignOrder(byte[] orderPayload)
    {
        ArgumentNullException.ThrowIfNull(orderPayload);

        byte[] keyBytes = Encoding.UTF8.GetBytes(SigningSecret);
        using var hmac = new HMACSHA256(keyBytes);
        return hmac.ComputeHash(orderPayload);
    }
}
