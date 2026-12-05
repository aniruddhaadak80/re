// open_config @ 0x1011238: 18 instructions, 1 blocks; structured decompile (arm64, aapcs64)
int32_t open_config(char *a1, int32_t a2, int32_t a3)
{
  int32_t local_20; // [sp-0x20] at entry
  int32_t local_1c; // [sp-0x1c] at entry
  char *local_18; // [sp-0x18] at entry

  local_18 = a1;
  local_1c = a2;
  local_20 = a3;
  printf("open %s %x %o\n", local_18, local_1c, local_20);
  return local_1c ^ local_20;
}
