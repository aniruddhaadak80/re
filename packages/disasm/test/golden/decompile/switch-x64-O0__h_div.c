// h_div @ 0x1001f60: 21 instructions, 4 blocks; structured decompile (x86_64, sysv)
int32_t h_div(int32_t a1, int32_t a2)
{
  int32_t local_14; // [sp-0x14] at entry
  int32_t local_10; // [sp-0x10] at entry
  int32_t local_c; // [sp-0xc] at entry

  local_c = a1;
  local_10 = a2;
  puts("handler div");
  if (local_10 == 0) {
    local_14 = 0;
    return local_14;
  }
  local_14 = local_c / local_10;
  return local_14;
}
