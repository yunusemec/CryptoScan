using System;

namespace Adventure.Graphics.Filters;

public sealed class FilmGrainFilter
{
    public void ApplyGrain(byte[] rgbaPixels, int intensity, int frameSeed)
    {
        ArgumentNullException.ThrowIfNull(rgbaPixels);

        var noise = new Random(frameSeed);
        for (int i = 0; i + 3 < rgbaPixels.Length; i += 4)
        {
            int delta = noise.Next(-intensity, intensity + 1);
            rgbaPixels[i] = ClampByte(rgbaPixels[i] + delta);
            rgbaPixels[i + 1] = ClampByte(rgbaPixels[i + 1] + delta);
            rgbaPixels[i + 2] = ClampByte(rgbaPixels[i + 2] + delta);
        }
    }

    private static byte ClampByte(int value)
    {
        return (byte)Math.Clamp(value, 0, 255);
    }
}
