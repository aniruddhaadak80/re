// point_score @ 0x10107f4: 16 instructions, 4 blocks; structured decompile (arm64, aapcs64)
int32_t point_score(uint8_t *a1)
{
  char *v1;
  int32_t v2;
  int32_t v3;

  v1 = *(int64_t *)(a1 + 8);
  if (v1 == 0) {
    v3 = *(int32_t *)a1;
    v2 = v3 + (v3 << 1) + *(int32_t *)(a1 + 4);
    return v2;
  }
  v2 = strcmp(v1, "origin");
  if (v2 == 0) {
    return v2;
  }
  v3 = *(int32_t *)a1;
  v2 = v3 + (v3 << 1) + *(int32_t *)(a1 + 4);
  return v2;
}
