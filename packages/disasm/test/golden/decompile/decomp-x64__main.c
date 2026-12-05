// main @ 0x1b40: 81 instructions, 6 blocks; structured decompile (x86_64, sysv)
int main(int32_t a1, uint8_t *a2)
{
  int64_t __undef_rcx; // register clobbered by a call
  int64_t __undef_r8; // register clobbered by a call
  int64_t __undef_r9; // register clobbered by a call
  int64_t __undef_rdx; // register clobbered by a call
  int32_t v1;
  int32_t v2;
  int32_t v3;
  char *v4;
  char *v5;
  int64_t __undef_rdi; // register clobbered by a call
  int64_t __undef_rsi; // register clobbered by a call
  void *v6;
  int64_t local_68; // [sp-0x68] at entry
  int32_t local_58; // [sp-0x58] at entry
  int32_t local_54; // [sp-0x54] at entry
  int32_t local_48; // [sp-0x48] at entry
  int32_t local_44; // [sp-0x44] at entry
  int64_t local_40; // [sp-0x40] at entry
  int32_t local_34; // [sp-0x34] at entry

  local_48 = a1;
  local_44 = a1 + a1;
  local_40 = a1 >= 3 ? "origin" : (void *)0x5c8;
  __asm__("movaps xmm0, [0x5b0]");
  __asm__("movaps [rbp-0x60], xmm0");
  local_58 = 5;
  local_54 = a1;
  local_34 = point_score(&local_48);
  v1 = count_pairs(&local_68, 6, 7, __undef_rcx, __undef_r8, __undef_r9);
  v2 = count_char(*(int64_t *)a2, 0x2f, __undef_rdx);
  v3 = drain(a1 * 0x32);
  if (a1 < 2) {
    v4 = "revlens";
  } else {
    v4 = *(int64_t *)(a2 + 8);
  }
  v5 = dup_upper(v4);
  if (v5 != 0) {
    v6 = v5;
    puts(v5);
    free(v6);
  }
  __asm__("xorps xmm0, xmm0");
  __asm__("cvtsi2sd xmm0, ebx");
  __asm__("mulsd xmm0, [0x540]");
  printf("%u %d\n", mix(a1, 0x4d), v1 + local_34 + v3 + v2 + in_box(a1 * 8 - a1, a1 - 1) + classify_temp(__undef_rdi, __undef_rsi, __undef_rdx, __undef_rcx));
  return 0;
}
