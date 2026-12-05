// classify_temp @ 0x1870: 12 instructions, 1 blocks; structured decompile (x86_64, sysv)
int32_t classify_temp(void)
{
  bool v1;

  v1 = xmm0 > *(double *)0x548;
  __asm__("xorpd xmm1, xmm1");
  return xmm1 <= xmm0 ? v1 + 1 : 0;
}
