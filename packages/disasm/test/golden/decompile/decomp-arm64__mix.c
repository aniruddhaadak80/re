// mix @ 0x1010a38: 6 instructions, 1 blocks; structured decompile (arm64, aapcs64)
int32_t mix(int32_t a1, int32_t a2)
{
  int32_t v1;

  v1 = (uint32_t)a2 >> 3 ^ a1 << 5;
  return ((uint32_t)v1 > 0x3e8 ? v1 - 0x3e8 : v1) | 1;
}
