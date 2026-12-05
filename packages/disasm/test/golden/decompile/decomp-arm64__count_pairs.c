// count_pairs @ 0x1010834: 30 instructions, 11 blocks; structured decompile (arm64, aapcs64)
int32_t count_pairs(uint8_t *a1, int32_t a2, int32_t a3)
{
  int64_t v1;
  int32_t v2;
  uint8_t *v3;
  int64_t v4;
  int64_t v5;
  int32_t v6;
  int64_t v7;
  uint8_t *v8;
  int32_t v9;
  bool v10;

  if (a2 < 1) {
    v2 = 0;
    return v2;
  }
  v1 = 0;
  v2 = 0;
  v3 = a1 + 4;
  v4 = a2 - 1;
  do {
    v5 = v1 + 1;
    if ((uint64_t)v5 < a2) {
      v6 = *(int32_t *)(a1 + v1 * 4);
      v7 = v4;
      v8 = v3;
      while (true) {
        v9 = *(int32_t *)v8;
        v8 += 4;
        if (v9 + v6 == a3) {
          break;
        }
        v10 = v7 != 1;
        v7--;
        if (v10) {
          continue;
        }
        goto L_101085c;
      }
      v2++;
    }
  L_101085c:
    v3 += 4;
    v4--;
    v1 = v5;
  } while (v5 != a2);
  return v2;
}
