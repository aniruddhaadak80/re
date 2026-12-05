// dispatch @ 0x1001fa0: 22 instructions, 4 blocks; structured decompile (x86_64, sysv)
int32_t dispatch(int32_t a1, int32_t a2, int32_t a3)
{
  int32_t local_18; // [sp-0x18] at entry
  int32_t local_14; // [sp-0x14] at entry
  int32_t local_10; // [sp-0x10] at entry
  int32_t local_c; // [sp-0xc] at entry

  local_10 = a1;
  local_14 = a2;
  local_18 = a3;
  if ((uint32_t)local_10 < 4) {
    local_c = ((void (*)())((int64_t *)&HANDLERS)[local_10])(local_14, local_18);
    return local_c;
  }
  local_c = 0;
  return local_c;
}
