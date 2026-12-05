// char_class @ 0x1010cf4: 80 instructions, 21 blocks; structured decompile (arm64, aapcs64)
int32_t char_class(char *a1)
{
  char *v1;
  int32_t v2;
  int32_t v3;

  v1 = a1;
  v2 = 0;
  while (true) {
    v3 = *v1;
    if (v3 > 0x63) {
      if (v3 > 0x65) {
        if (v3 == 0x66) {
          v2 = strlen(v1);
          v1++;
          continue;
        }
        if (v3 != 0x67) {
          goto L_1010e10;
        }
        hit(7);
        hit(v2);
        v2++;
        v1++;
        continue;
      }
      if (v3 == 0x64) {
        v2 -= 4;
        v1++;
        continue;
      }
      if (v3 != 0x65) {
        goto L_1010e10;
      }
      puts("letter e");
      hit(5);
      v1++;
      continue;
    }
    if (v3 > 0x61) {
      if (v3 == 0x62) {
        hit(v2);
        v2 <<= 1;
        v1++;
        continue;
      }
      if (v3 != 0x63) {
        goto L_1010e10;
      }
      v2 = printf("letter c %d\n", v2) + v2;
      v1++;
      continue;
    }
    if (v3 == 0x61) {
      puts("letter a");
      v2++;
      v1++;
      continue;
    }
    if (v3 == 0) {
      break;
    }
    goto L_1010e10;
  L_1010e10:
    v2--;
    v1++;
  }
  return v2;
}
