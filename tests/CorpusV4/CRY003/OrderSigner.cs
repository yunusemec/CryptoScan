using System;
using System.Security.Cryptography;
using System.Text;

namespace Commerce.Orders
{
    public sealed class OrderSigner
    {
        private const string SigningSecret = "ord-prod-9f2a8c1e7b4450d9a3e1c6b8";

        public string SignReceipt(string orderNumber, decimal totalAmount)
        {
            byte[] keyBytes = Encoding.UTF8.GetBytes(SigningSecret);
            byte[] message = Encoding.UTF8.GetBytes($"{orderNumber}:{totalAmount:F2}");
            using var mac = new HMACSHA256(keyBytes);
            return Convert.ToHexString(mac.ComputeHash(message));
        }
    }
}
