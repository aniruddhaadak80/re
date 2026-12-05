// main @ 0x1010a50: 84 instructions, 6 blocks; structured decompile (arm64, aapcs64)
int main(int32_t a1, uint8_t *a2)
{
  int32_t v1;
  int32_t v2;
  int32_t v3;
  int32_t v4;
  char *v5;
  void *v6;
  int64_t local_70; // [sp-0x70] at entry
  int32_t local_60; // [sp-0x60] at entry
  int32_t local_5c; // [sp-0x5c] at entry
  int32_t local_50; // [sp-0x50] at entry
  int32_t local_4c; // [sp-0x4c] at entry
  int64_t local_48; // [sp-0x48] at entry

  __asm__("ldr q0, [x8, #0x580]");
  local_50 = a1;
  local_4c = a1 << 1;
  local_60 = 5;
  local_5c = a1;
  local_48 = a1 > 2 ? "origin" : (void *)0x1000598;
  __asm__("str q0, [sp]");
  v1 = point_score(&local_50);
  v2 = count_pairs(&local_70, 6, 7);
  v3 = count_char(*(int64_t *)a2, 0x2f);
  v4 = drain(a1 * 0x32);
  if (a1 < 2) {
    v5 = dup_upper("revlens");
    if (v5 != 0) {
      goto L_1010b18;
    }
  } else {
    v5 = dup_upper(*(int64_t *)(a2 + 8));
    if (v5 != 0) {
      goto L_1010b18;
    }
  }
L_1010b28:
  __asm__("scvtf d0, w19");
  __asm__("fmov d1, x8");
  __asm__("fmul d0, d0, d1");
  printf("%u %d\n", mix(a1, 0x4d), v2 + v1 + v3 + v4 + in_box((a1 << 3) - a1, a1 - 1) + classify_temp());
  return 0;
L_1010b18:
  v6 = v5;
  puts(v5);
  free(v6);
  goto L_1010b28;
}
