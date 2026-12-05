// h_div @ 0x1ef0: 19 instructions, 4 blocks; structured decompile (x86_64, sysv)
int32_t h_div(int32_t a1, int32_t a2)
{
  int32_t v1;

  puts("handler div");
  if (a2 == 0) {
    v1 = 0;
    return v1;
  }
  v1 = a1 / a2;
  return v1;
}
