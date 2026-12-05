// count_char @ 0x10108ac: 13 instructions, 5 blocks; structured decompile (arm64, aapcs64)
int64_t count_char(uint8_t *a1, int32_t a2)
{
  int32_t v1;
  uint8_t *v2;
  int64_t v3;
  uint8_t *v4;
  bool v5;

  v1 = *a1;
  if (v1 == 0) {
    return 0;
  }
  v2 = a1;
  v3 = 0;
  v4 = v2 + 1;
  do {
    v5 = v1 == (a2 & 0xff);
    v1 = *v4;
    v4++;
    v3 = v5 ? v3 + 1 : v3;
  } while (v1 != 0);
  return v3;
}
