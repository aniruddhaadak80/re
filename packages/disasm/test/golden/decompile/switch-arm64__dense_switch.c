// dense_switch @ 0x1010ab0: 81 instructions, 13 blocks; structured decompile (arm64, aapcs64)
int32_t dense_switch(int32_t a1)
{
  int32_t v1;
  int32_t v2;

  if ((uint32_t)a1 > 9) {
    puts("op default");
    v1 = -1;
    return v1;
  }
  v1 = 0xe7;
  switch (a1) {
  case 0:
    puts("op zero");
    return 0;
  case 1:
    hit(0x11);
    hit(0x12);
    return 3;
  case 2:
    v2 = printf("op two %d\n", 2);
    return v2 + (v2 << 1);
  case 3:
    puts("op three");
    hit(3);
    return 9;
  case 4:
    hit(0xb);
    return 0x21;
  case 5:
    printf("op five %d %d\n", 5, 5);
    return 0xf;
  case 6:
    hit(6);
    puts("op six");
    return 0x12;
  case 7:
    return v1;
  case 8:
    puts("op eight");
    hit(0x40);
    return 0xc0;
  case 9:
    puts("op nine");
    return -0x1b;
  }
}
