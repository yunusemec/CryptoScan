using System;

namespace GraphicsLab.Filters
{
    public sealed class SpriteDitherFilter
    {
        public void ApplyNoiseDither(byte[] rgbPixels, int intensity)
        {
            int bound = Math.Clamp(intensity, 1, 32);
            for (int i = 0; i < rgbPixels.Length; i++)
            {
                int delta = Random.Shared.Next(-bound, bound + 1);
                rgbPixels[i] = (byte)Math.Clamp(rgbPixels[i] + delta, 0, 255);
            }
        }

        public void ShufflePalette(uint[] paletteSwatches)
        {
            Random.Shared.Shuffle(paletteSwatches);
        }
    }
}
