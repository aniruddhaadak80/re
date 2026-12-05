// open_config @ 0x1f60: 18 instructions, 1 blocks; structured decompile (x86_64, sysv)
int32_t open_config(char *a1, int32_t a2, int32_t a3)
{
  printf("open %s %x %o\n", a1, a2, a3);
  return a3 ^ a2;
}
