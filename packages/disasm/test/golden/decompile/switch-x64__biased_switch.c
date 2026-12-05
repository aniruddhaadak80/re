// biased_switch @ 0x1c20: 61 instructions, 16 blocks; structured decompile (x86_64, sysv)
int32_t biased_switch(int32_t a1)
{
  int32_t v2;
  char *v3;

  switch (a1) {
  case 100:
    v2 = 0x100;
    hit(v2);
    return 1;
  case 101:
    v3 = "b101";
    puts(v3);
    return 1;
  case 102:
    return printf("b102 %d\n", 0x66) + 1;
  case 104:
    hit(0x104);
    v2 = 0x68;
    hit(v2);
    return 1;
  case 105:
    puts("b105");
    return 6;
  case 106:
    return 0x6b;
  case 108:
    hit(0x108);
    v3 = "b108";
    puts(v3);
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
  default:
    hit(-1);
    return 0;
  }
}
