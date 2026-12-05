// dispatch @ 0x1f20: 13 instructions, 3 blocks; structured decompile (x86_64, sysv)
int32_t dispatch(int32_t a1, int32_t a2, int32_t a3)
{
  if ((uint32_t)a1 <= 3) {
    return ((void (*)())((int64_t *)&HANDLERS)[a1])(a2, a3) /* one of: h_add, h_sub, h_mul, h_div (table) */;
  }
  return 0;
}
