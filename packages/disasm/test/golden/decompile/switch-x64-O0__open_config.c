// open_config @ 0x1002020: 17 instructions, 1 blocks; structured decompile (x86_64, sysv)
int32_t open_config(char *a1, int32_t a2, int32_t a3)
{
  int32_t local_18; // [sp-0x18] at entry
  int32_t local_14; // [sp-0x14] at entry
  char *local_10; // [sp-0x10] at entry

  local_10 = a1;
  local_14 = a2;
  local_18 = a3;
  printf("open %s %x %o\n", local_10, local_14, local_18);
  return local_14 ^ local_18;
}
