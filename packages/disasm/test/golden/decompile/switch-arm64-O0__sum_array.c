// sum_array @ 0x1011310: 31 instructions, 9 blocks; structured decompile (arm64, aapcs64)
int32_t sum_array(int32_t *a1, int32_t a2)
{
  int32_t local_14; // [sp-0x14] at entry
  int32_t local_10; // [sp-0x10] at entry
  int32_t local_c; // [sp-0xc] at entry
  int32_t *local_8; // [sp-0x8] at entry

  local_8 = a1;
  local_c = a2;
  local_10 = 0;
  local_14 = 0;
  while (local_14 < local_c) {
    if (local_8[local_14] >= 0) {
      local_10 += local_8[local_14];
      local_14++;
      continue;
    }
    return local_10;
  }
  return local_10;
}
