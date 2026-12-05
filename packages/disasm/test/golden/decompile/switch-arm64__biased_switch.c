// biased_switch @ 0x1010bf4: 64 instructions, 16 blocks; structured decompile (arm64, aapcs64)
int32_t biased_switch(int32_t a1)
{
  int32_t v1;
  int32_t v2;
  int32_t v3;
  char *v4;

  v1 = a1 - 0x64;
  if ((uint32_t)v1 > 0xb) {
    hit(-1);
    v2 = 0;
    return v2;
  }
  v2 = 0x6b;
  switch (v1 + 0x64) {
  case 100:
    v3 = 0x100;
    hit(v3);
    return 1;
  case 101:
    v4 = "b101";
    puts(v4);
    return 1;
  case 102:
    return printf("b102 %d\n", 0x66) + 1;
  case 103: case 107:
    hit(-1);
    v2 = 0;
    return v2;
  case 104:
    hit(0x104);
    v3 = 0x68;
    hit(v3);
    return 1;
  case 105:
    puts("b105");
    return 6;
  case 106:
    return v2;
  case 108:
    hit(0x108);
    v4 = "b108";
    puts(v4);
    return 1;
  case 109:
    printf("b109 %d %d\n", 0x6d, 0);
    return 1;
  case 110:
    return 0x1b9;
  case 111:
    hit(0x111);
    hit(0xb);
    return 0xc;
  }
}
