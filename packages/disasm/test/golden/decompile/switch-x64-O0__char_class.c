// char_class @ 0x1001d10: 32 instructions, 7 blocks; structured decompile (x86_64, sysv)
int32_t char_class(uint8_t *a1)
{
  int32_t v1;
  int64_t local_20; // [sp-0x20] at entry
  int32_t local_14; // [sp-0x14] at entry
  uint8_t *local_10; // [sp-0x10] at entry

  local_10 = a1;
  local_14 = 0;
  while (*local_10 != 0) {
    v1 = *local_10 - 0x61;
    local_20 = v1;
    if ((uint32_t)v1 > 6) {
      local_14--;
      local_10++;
      continue;
    }
    goto *((void *)0x10005b4 + *(int32_t *)((void *)0x10005b4 + local_20 * 4)); // unresolved indirect jump
  }
  return local_14;
}
