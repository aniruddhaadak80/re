// h_div @ 0x1010f44: 15 instructions, 4 blocks; structured decompile (arm64, aapcs64)
int32_t h_div(int32_t a1, int32_t a2)
{
  int32_t v1;
  int32_t v2;

  v1 = a1;
  puts("handler div");
  if (a2 == 0) {
    v2 = 0;
    return v2;
  }
  v2 = v1 / a2;
  return v2;
}
