// check_password @ 0x10107f8: 18 instructions, 1 blocks; structured decompile (arm64, aapcs64)
int32_t check_password(char *a1)
{
  bool v1;
  int32_t v2;

  v1 = strcmp(a1, "revlens-secret-key") == 0;
  v2 = v1;
  puts(v1 ? "access granted" : "access denied");
  return v2;
}
