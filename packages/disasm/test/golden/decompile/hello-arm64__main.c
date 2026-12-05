// main @ 0x10108b4: 44 instructions, 3 blocks; structured decompile (arm64, aapcs64)
int main(int32_t a1, uint8_t *a2)
{
  uint8_t *v1;
  int32_t v2;
  int64_t v3;
  int32_t v4;

  v1 = a2;
  printf("hello from revlens %d\n", classify(a1));
  v2 = sum_to(a1 + (a1 << 2) << 1);
  if (a1 >= 2) {
    v2 = check_password(*(int64_t *)(v1 + 8)) + v2;
  }
  deep1(a1);
  v3 = a1 * 0x55555556;
  v4 = ((uint64_t)v3 >> 0x20) + ((uint64_t)v3 >> 0x3f);
  printf("%s %d\n", (uint8_t *)&greetings.rel + ((int32_t *)&greetings.rel)[a1 - (v4 + (v4 << 1))], fib(a1 + 5));
  return v2 & 0xff;
}
