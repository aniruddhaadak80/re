// classify_temp @ 0x1870: 12 instructions, 1 blocks; structured decompile (x86_64, sysv)
int32_t classify_temp(int64_t a1, int64_t a2, int64_t a3, int64_t a4)
{
  bool v1;

  v1 = xmm0 > *(double *)0x548;
  __asm__("xorpd xmm1, xmm1");
  return xmm1 <= xmm0 ? v1 + 1 : 0;
}
