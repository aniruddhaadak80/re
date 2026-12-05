// classify_temp @ 0x10107d4: 8 instructions, 1 blocks; structured decompile (arm64, aapcs64)
int32_t classify_temp(void)
{
  __asm__("fmov d1, x8");
  return d0 < 0.0 ? 0 : d0 > d1 ? 2 : 1;
}
