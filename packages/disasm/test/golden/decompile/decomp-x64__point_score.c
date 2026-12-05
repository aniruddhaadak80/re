// point_score @ 0x18a0: 21 instructions, 5 blocks; structured decompile (x86_64, sysv)
int32_t point_score(uint8_t *a1)
{
  char *v1;
  int32_t v2;
  int32_t v3;

  v1 = *(int64_t *)(a1 + 8);
  if (v1 == 0 || strcmp(v1, "origin") != 0) {
    v2 = *(int32_t *)a1;
    v3 = v2 + v2 * 2 + *(int32_t *)(a1 + 4);
    return v3;
  }
  v3 = 0;
  return v3;
}
