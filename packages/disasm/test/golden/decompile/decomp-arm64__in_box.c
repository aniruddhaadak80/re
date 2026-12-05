// in_box @ 0x10107b8: 7 instructions, 1 blocks; structured decompile (arm64, aapcs64)
int32_t in_box(int32_t a1, int32_t a2)
{
  return a2 <= 0 || (uint32_t)(a1 - 0xa) >= 0xb ? (a2 | a1) >> 0x1f : 1;
}
