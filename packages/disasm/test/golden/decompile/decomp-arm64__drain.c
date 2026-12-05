// drain @ 0x10108e0: 9 instructions, 3 blocks; structured decompile (arm64, aapcs64)
int32_t drain(int32_t a1)
{
  int32_t v1;
  int32_t *v2;
  bool v3;

  v1 = 0;
  v2 = *(int64_t *)(void *)0x1020df8;
  do {
    *v2 = a1;
    v3 = a1 > 7;
    a1 -= 7;
    v1++;
  } while (v3);
  return v1;
}
