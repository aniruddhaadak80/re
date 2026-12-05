// in_box @ 0x1850: 13 instructions, 1 blocks; structured decompile (x86_64, sysv)
int32_t in_box(int32_t a1, int32_t a2)
{
  int32_t v1;

  v1 = (a2 | a1) >> 0x1f;
  return (uint32_t)(a1 - 0xa) >= 0xb ? v1 : a2 <= 0 ? v1 : 1;
}
