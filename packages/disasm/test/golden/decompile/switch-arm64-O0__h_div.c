// h_div @ 0x1011138: 23 instructions, 5 blocks; structured decompile (arm64, aapcs64)
int32_t h_div(int32_t a1, int32_t a2)
{
  int32_t local_1c; // [sp-0x1c] at entry
  int32_t local_18; // [sp-0x18] at entry
  int32_t local_14; // [sp-0x14] at entry

  local_14 = a1;
  local_18 = a2;
  puts("handler div");
  if (local_18 == 0) {
    local_1c = 0;
    return local_1c;
  }
  local_1c = local_14 / local_18;
  return local_1c;
}
