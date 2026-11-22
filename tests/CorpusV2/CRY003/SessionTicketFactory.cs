// EXPECT: NONE
using System;
using System.Security.Cryptography;

namespace Proseware.Web.Sessions;

public sealed class SessionTicketFactory
{
    private const int KeyBytes = 32;
    private const int IvBytes = 16;
    private const int MacBytes = 32;

    private readonly byte[] _encryptionKey;
    private readonly byte[] _macKey;

    public SessionTicketFactory()
    {
        _encryptionKey = new byte[KeyBytes];
        RandomNumberGenerator.Fill(_encryptionKey);
        _macKey = new byte[KeyBytes];
        RandomNumberGenerator.Fill(_macKey);
    }

    public byte[] Issue(ReadOnlySpan<byte> state)
    {
        byte[] iv = new byte[IvBytes];
        RandomNumberGenerator.Fill(iv);
        using Aes aes = Aes.Create();
        aes.Key = _encryptionKey;
        byte[] body = aes.EncryptCbc(state, iv);
        byte[] ticket = new byte[IvBytes + body.Length + MacBytes];
        iv.CopyTo(ticket, 0);
        body.CopyTo(ticket, IvBytes);
        HMACSHA256.HashData(_macKey, ticket.AsSpan(0, IvBytes + body.Length), ticket.AsSpan(IvBytes + body.Length));
        return ticket;
    }

    public byte[] Redeem(ReadOnlySpan<byte> ticket)
    {
        ReadOnlySpan<byte> signed = ticket[..^MacBytes];
        Span<byte> expected = stackalloc byte[MacBytes];
        HMACSHA256.HashData(_macKey, signed, expected);
        if (!CryptographicOperations.FixedTimeEquals(expected, ticket[^MacBytes..]))
            throw new CryptographicException("Ticket MAC mismatch.");
        using Aes aes = Aes.Create();
        aes.Key = _encryptionKey;
        return aes.DecryptCbc(signed[IvBytes..], signed[..IvBytes]);
    }
}
