// check_password @ 0x10018e0: 18 instructions, 1 blocks; structured decompile (x86_64, sysv)
int32_t check_password(char *a1)
{
  int32_t v1;
  bool v2;

  v1 = strcmp(a1, "revlens-secret-key");
  v2 = v1 == 0;
  puts(v1 == 0 ? "access granted" : "access denied");
  return v2;
}
