// char_class @ 0x1d00: 72 instructions, 14 blocks; structured decompile (x86_64, sysv)
int32_t char_class(char *a1)
{
  char *v1;
  int32_t v2;
  int32_t v3;

  v1 = a1;
  v2 = 0;
  while (true) {
    v3 = *v1;
    switch (v3) {
    case 'a':
      puts("letter a");
      goto L_1dd4;
    case 'b':
      hit(v2);
      v2 += v2;
      v1++;
      continue;
    case 'c':
      v2 += printf("letter c %d\n", v2);
      v1++;
      continue;
    case 'd':
      v2 -= 4;
      v1++;
      continue;
    case 'e':
      puts("letter e");
      hit(5);
      v1++;
      continue;
    case 'f':
      v2 = strlen(v1);
      v1++;
      continue;
    case 'g':
      hit(7);
      hit(v2);
      goto L_1dd4;
    default:
      break;
    }
    if (v3 == 0) {
      break;
    }
    v2--;
    v1++;
    continue;
  L_1dd4:
    v2++;
    v1++;
  }
  return v2;
}
