// drain @ 0x1990: 11 instructions, 3 blocks; structured decompile (x86_64, sysv)
int32_t drain(int32_t a1)
{
  int32_t v1;
  bool v2;

  v1 = 0;
  do {
    sink = a1;
    v1++;
    v2 = a1 > 7;
    a1 -= 7;
  } while (v2);
  return v1;
}
