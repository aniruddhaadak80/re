// count_char @ 0x1950: 21 instructions, 5 blocks; structured decompile (x86_64, sysv)
int64_t count_char(uint8_t *a1, int8_t a2, int64_t a3)
{
  int8_t v1;
  uint8_t *v2;
  int64_t v3;

  v1 = *a1;
  if (v1 == 0) {
    return 0;
  }
  v2 = a1 + 1;
  v3 = 0;
  do {
    v3 += v1 == a2;
    v1 = *v2;
    v2++;
  } while (v1 != 0);
  return v3;
}
