// count_pairs @ 0x18e0: 36 instructions, 11 blocks; structured decompile (x86_64, sysv)
int32_t count_pairs(int32_t *a1, int32_t a2, int32_t a3, int64_t a4, int64_t a5, int64_t a6)
{
  int64_t v1;
  int64_t v2;
  uint8_t *v3;
  int32_t v4;
  int64_t v5;
  int32_t v6;
  int64_t v7;

  if (a2 <= 0) {
    return 0;
  }
  v1 = 0;
  v2 = a2;
  v3 = a1;
  v4 = 0;
  do {
    v5 = v1;
    v1++;
    if ((uint64_t)v1 < a2) {
      v6 = a1[v5];
      v7 = 1;
      while (*(int32_t *)(v3 + v7 * 4) + v6 != a3) {
        v7++;
        if (v2 != v7) {
          continue;
        }
        goto L_1903;
      }
      v4++;
    }
  L_1903:
    v3 += 4;
    v2--;
  } while (v1 != a2);
  return v4;
}
