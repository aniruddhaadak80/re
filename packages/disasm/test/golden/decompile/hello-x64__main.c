// main @ 0x10019c0: 52 instructions, 3 blocks; structured decompile (x86_64, sysv)
int main(int32_t a1, uint8_t *a2)
{
  uint8_t *v1;
  int32_t v2;
  int32_t v3;
  int64_t v4;
  int32_t v5;

  v1 = a2;
  printf("hello from revlens %d\n", classify(a1));
  v2 = a1 + a1;
  v3 = sum_to(v2 + v2 * 4);
  if (a1 >= 2) {
    v3 += check_password(*(int64_t *)(v1 + 8));
  }
  deep1(a1);
  v4 = a1 * 0x55555556;
  v5 = ((uint64_t)v4 >> 0x20) + ((uint64_t)v4 >> 0x3f);
  printf("%s %d\n", ((int32_t *)&greetings.rel)[a1 - (v5 + v5 * 2)] + &greetings.rel, fib(a1 + 5));
  return (uint8_t)v3;
}
