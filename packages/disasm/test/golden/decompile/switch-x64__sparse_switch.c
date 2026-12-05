// sparse_switch @ 0x1e00: 28 instructions, 11 blocks; structured decompile (x86_64, sysv)
int32_t sparse_switch(int32_t a1)
{
  int32_t v1;

  v1 = 0;
  if (a1 > 0x1116f) {
    if (a1 == 0x11170) {
      v1 = 3;
      hit(a1);
      return v1;
    }
    if (a1 != 0x895440) {
      return v1;
    }
    v1 = 4;
    hit(a1);
    return v1;
  }
  if (a1 == 7) {
    v1 = 1;
    hit(a1);
    return v1;
  }
  if (a1 != 0x3e8) {
    return v1;
  }
  v1 = 2;
  hit(a1);
  return v1;
}
