// RevLens starter capability rules, written for RevLens in the capa rule format (see rules.ts).
// None of these rules are copied from capa-rules; the format and the idea of mapping capabilities
// to MITRE ATT&CK and MBC come from Mandiant capa (Apache-2.0), credited in NOTICE.
// Each rule says what it looks for in its description, so a match can be checked by hand.
export const STARTER_CAPA_RULES = String.raw`
rule:
  meta:
    name: check for debugger with API
    namespace: anti-analysis/anti-debugging/debugger-detection
    description: Calls a Windows API that reports whether a debugger is attached.
    scopes: {static: function}
    att&ck: ['Defense Evasion::Debugger Evasion [T1622]']
    mbc: ['Anti-Behavioral Analysis::Debugger Detection [B0001]']
  features:
    - or:
      - api: IsDebuggerPresent
      - api: CheckRemoteDebuggerPresent
      - and:
        - or:
          - api: NtQueryInformationProcess
          - api: ZwQueryInformationProcess
        - or:
          - number: 0x7 = ProcessDebugPort
          - number: 0x1E = ProcessDebugObjectHandle
          - number: 0x1F = ProcessDebugFlags
---
rule:
  meta:
    name: check for PEB BeingDebugged flag
    namespace: anti-analysis/anti-debugging/debugger-detection
    description: Reads the Process Environment Block through fs:[0x30] or gs:[0x60] and looks at BeingDebugged or NtGlobalFlag.
    scopes: {static: basic block}
    att&ck: ['Defense Evasion::Debugger Evasion [T1622]']
    mbc: ['Anti-Behavioral Analysis::Debugger Detection [B0001]']
  features:
    - and:
      - characteristic: peb access
      - or:
        - offset: 0x2 = BeingDebugged
        - offset: 0x68 = NtGlobalFlag (32-bit)
        - offset: 0xBC = NtGlobalFlag (64-bit)
---
rule:
  meta:
    name: check for debugger via TracerPid
    namespace: anti-analysis/anti-debugging/debugger-detection
    description: Reads the TracerPid field of /proc/self/status, which is non-zero under a debugger.
    scopes: {static: function}
    att&ck: ['Defense Evasion::Debugger Evasion [T1622]']
    mbc: ['Anti-Behavioral Analysis::Debugger Detection [B0001]']
  features:
    - and:
      - os: linux
      - or:
        - substring: TracerPid
        - string: /\/proc\/self\/status/
---
rule:
  meta:
    name: trace or attach to a process with ptrace
    namespace: host-interaction/process/trace
    description: Calls ptrace, used by debuggers and by programs that block debuggers with PTRACE_TRACEME.
    scopes: {static: function}
    att&ck: ['Defense Evasion::Debugger Evasion [T1622]']
  features:
    - api: ptrace
---
rule:
  meta:
    name: detect virtual machine through strings
    namespace: anti-analysis/anti-vm/vm-detection
    description: Contains two or more names of hypervisors, guest tools or sandbox DLLs.
    scopes: {static: file}
    att&ck: ['Defense Evasion::Virtualization/Sandbox Evasion::System Checks [T1497.001]']
    mbc: ['Anti-Behavioral Analysis::Virtual Machine Detection [B0009]']
  features:
    - 2 or more:
      - string: /vmware/i
      - string: /virtualbox|vbox(guest|service|tray|mouse)/i
      - string: /qemu/i
      - string: /\bxen(vbd|net|bus)?\b/i
      - substring: SbieDll
      - substring: Hyper-V
      - string: /vmtoolsd|vmsrvc|vmusrvc/i
---
rule:
  meta:
    name: check for hypervisor with CPUID
    namespace: anti-analysis/anti-vm/vm-detection
    description: Runs CPUID with leaf 0x40000000, which returns the hypervisor vendor string inside a VM.
    scopes: {static: basic block}
    att&ck: ['Defense Evasion::Virtualization/Sandbox Evasion::System Checks [T1497.001]']
    mbc: ['Anti-Behavioral Analysis::Virtual Machine Detection [B0009]']
  features:
    - and:
      - mnemonic: cpuid
      - number: 0x40000000 = hypervisor leaf
---
rule:
  meta:
    name: measure elapsed time
    namespace: anti-analysis/anti-sandbox/timing
    description: Reads a clock twice or reads two different clocks in one function, the shape of a timing check.
    scopes: {static: function}
    att&ck: ['Defense Evasion::Virtualization/Sandbox Evasion::Time Based Evasion [T1497.003]']
    mbc: ['Anti-Behavioral Analysis::Sandbox Detection [B0007]']
  features:
    - or:
      - count(api(GetTickCount)): 2 or more
      - count(api(GetTickCount64)): 2 or more
      - count(api(QueryPerformanceCounter)): 2 or more
      - count(api(clock_gettime)): 2 or more
      - count(api(gettimeofday)): 2 or more
      - count(mnemonic(rdtsc)): 2 or more
      - 2 or more:
        - api: GetTickCount
        - api: GetTickCount64
        - api: QueryPerformanceCounter
        - api: timeGetTime
        - mnemonic: rdtsc
---
rule:
  meta:
    name: delay execution
    namespace: anti-analysis/anti-sandbox/delay
    description: Sleeps. Sandboxes with short run times can miss what comes after, but most programs that sleep simply wait, so this alone is a weak signal.
    scopes: {static: function}
    att&ck: ['Defense Evasion::Virtualization/Sandbox Evasion::Time Based Evasion [T1497.003]']
    mbc: ['Anti-Behavioral Analysis::Dynamic Analysis Evasion::Delayed Execution [B0003.003]']
  features:
    - or:
      - api: Sleep
      - api: SleepEx
      - api: NtDelayExecution
      - api: usleep
      - api: nanosleep
      - api: sleep
---
rule:
  meta:
    name: contain obfuscated stack string
    namespace: anti-analysis/obfuscation/string/stackstring
    description: Builds text on the stack one immediate at a time, which hides it from a plain strings listing.
    scopes: {static: function}
    att&ck: ['Defense Evasion::Obfuscated Files or Information [T1027]']
    mbc: ['Anti-Static Analysis::Executable Code Obfuscation [B0032]']
  features:
    - characteristic: stack string
---
rule:
  meta:
    name: packed with UPX
    namespace: anti-analysis/packer/upx
    description: Has the section names or magic UPX leaves in packed executables.
    scopes: {static: file}
    att&ck: ['Defense Evasion::Obfuscated Files or Information::Software Packing [T1027.002]']
    mbc: ['Anti-Static Analysis::Software Packing [F0001]']
  features:
    - or:
      - section: UPX0
      - section: UPX1
      - and:
        - substring: UPX!
        - substring: UPX0
---
rule:
  meta:
    name: encode data using XOR
    namespace: data-manipulation/encoding/xor
    description: XORs with a non-zero value inside a tight loop (a block that jumps back to itself), the shape of a XOR decode or encode routine. Hash and checksum constants in the same block rule it out.
    scopes: {static: basic block}
    att&ck: ['Defense Evasion::Obfuscated Files or Information [T1027]']
    mbc: ['Data::Encode Data::XOR [C0026.002]']
  features:
    - and:
      - characteristic: tight loop
      - characteristic: nzxor
      - not:
        - or:
          - number: 0xEDB88320 = CRC32
          - number: 0x04C11DB7 = CRC32
          - number: 0x01000193 = FNV prime
          - number: 0x82F63B78 = CRC32C
---
rule:
  meta:
    name: encode data using Base64
    namespace: data-manipulation/encoding/base64
    description: References the standard Base64 alphabet.
    scopes: {static: function}
    mbc: ['Data::Encode Data::Base64 [C0026.001]']
  features:
    - or:
      - string: ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/
      - string: ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=
      - string: ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_
---
rule:
  meta:
    name: hash data with CRC32
    namespace: data-manipulation/checksum/crc32
    description: Uses the CRC32 polynomial 0xEDB88320 (reflected) or 0x04C11DB7.
    scopes: {static: function}
    mbc: ['Data::Checksum::CRC32 [C0032.001]']
  features:
    - or:
      - number: 0xEDB88320
      - number: 0x04C11DB7
      - bytes: 00 00 00 00 96 30 07 77 2C 61 0E EE BA 51 09 99 = CRC32 table
---
rule:
  meta:
    name: hash data using FNV
    namespace: data-manipulation/hashing/fnv
    description: Uses the FNV-1 or FNV-1a offset basis and prime, often used to look up API names by hash.
    scopes: {static: function}
    mbc: ['Data::Non-Cryptographic Hash [C0030]']
  features:
    - or:
      - and:
        - number: 0x811C9DC5 = FNV32 offset basis
        - number: 0x01000193 = FNV32 prime
      - and:
        - number: 0xCBF29CE484222325 = FNV64 offset basis
        - number: 0x100000001B3 = FNV64 prime
---
rule:
  meta:
    name: hash data with MD5
    namespace: data-manipulation/hashing/md5
    description: Uses the MD5 initial state together with the first MD5 round constant.
    scopes: {static: function}
    mbc: ['Cryptography::Cryptographic Hash::MD5 [C0029.001]']
  features:
    - and:
      - number: 0x67452301
      - number: 0xEFCDAB89
      - or:
        - number: 0xD76AA478
        - number: 0x98BADCFE
      - not:
        - number: 0xC3D2E1F0
---
rule:
  meta:
    name: hash data with SHA-1
    namespace: data-manipulation/hashing/sha1
    description: Uses the SHA-1 initial state, including its fifth word 0xC3D2E1F0.
    scopes: {static: function}
    mbc: ['Cryptography::Cryptographic Hash::SHA1 [C0029.002]']
  features:
    - and:
      - number: 0x67452301
      - number: 0xC3D2E1F0
---
rule:
  meta:
    name: hash data with SHA-256
    namespace: data-manipulation/hashing/sha256
    description: Uses the SHA-256 initial state words.
    scopes: {static: function}
    mbc: ['Cryptography::Cryptographic Hash::SHA256 [C0029.003]']
  features:
    - and:
      - number: 0x6A09E667
      - number: 0xBB67AE85
      - number: 0x3C6EF372
---
rule:
  meta:
    name: encrypt data using AES
    namespace: data-manipulation/encryption/aes
    description: References the AES S-box, or uses the x86 AES-NI instructions.
    scopes: {static: function}
    mbc: ['Cryptography::Encrypt Data::AES [C0027.001]']
  features:
    - or:
      - bytes: 63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76 = AES S-box
      - bytes: 52 09 6A D5 30 36 A5 38 BF 40 A3 9E 81 F3 D7 FB = AES inverse S-box
      - mnemonic: aesenc
      - mnemonic: aesdec
---
rule:
  meta:
    name: encrypt data using RC4
    namespace: data-manipulation/encryption/rc4
    description: Fills a 256 entry table in a tight loop and XORs data in another loop of the same function, the RC4 key schedule and keystream shape.
    scopes: {static: function}
    mbc: ['Cryptography::Encrypt Data::RC4 [C0027.009]']
  features:
    - and:
      - basic block:
        - and:
          - characteristic: tight loop
          - number: 0x100
      - count(number(0x100)): 2 or more
      - characteristic: nzxor
      - characteristic: loop
      - not:
        - match: hash data with CRC32
---
rule:
  meta:
    name: use Windows cryptography API
    namespace: data-manipulation/encryption/windows-api
    description: Calls CryptoAPI or CNG to encrypt, decrypt or import keys.
    scopes: {static: function}
    mbc: ['Cryptography::Encrypt Data [C0027]']
  features:
    - or:
      - api: CryptEncrypt
      - api: CryptDecrypt
      - api: CryptImportKey
      - api: CryptDeriveKey
      - api: BCryptEncrypt
      - api: BCryptDecrypt
      - api: BCryptGenerateSymmetricKey
---
rule:
  meta:
    name: generate random numbers
    namespace: data-manipulation/prng
    description: Asks the OS or the C library for random numbers.
    scopes: {static: function}
    mbc: ['Cryptography::Generate Pseudo-random Sequence [C0021]']
  features:
    - or:
      - api: CryptGenRandom
      - api: BCryptGenRandom
      - api: RtlGenRandom
      - api: SystemFunction036
      - api: getrandom
      - api: arc4random
      - api: arc4random_buf
---
rule:
  meta:
    name: create process on Windows
    namespace: host-interaction/process/create
    description: Starts another program with CreateProcess, ShellExecute or WinExec.
    scopes: {static: function}
    att&ck: ['Execution::Native API [T1106]']
    mbc: ['Process::Create Process [C0017]']
  features:
    - and:
      - os: windows
      - or:
        - api: CreateProcess
        - api: CreateProcessAsUser
        - api: CreateProcessWithLogonW
        - api: CreateProcessInternal
        - api: ShellExecute
        - api: ShellExecuteEx
        - api: WinExec
        - api: NtCreateUserProcess
---
rule:
  meta:
    name: create process on Linux
    namespace: host-interaction/process/create
    description: Starts another program with an exec family call, posix_spawn, system or popen.
    scopes: {static: function}
    att&ck: ['Execution::Native API [T1106]']
    mbc: ['Process::Create Process [C0017]']
  features:
    - and:
      - or:
        - os: linux
        - os: macos
        - os: freebsd
      - or:
        - api: execve
        - api: execv
        - api: execvp
        - api: execvpe
        - api: execl
        - api: execlp
        - api: execle
        - api: posix_spawn
        - api: posix_spawnp
        - api: system
        - api: popen
---
rule:
  meta:
    name: fork process
    namespace: host-interaction/process/fork
    description: Forks the current process.
    scopes: {static: function}
    mbc: ['Process::Create Process [C0017]']
  features:
    - or:
      - api: fork
      - api: vfork
---
rule:
  meta:
    name: execute shell command
    namespace: host-interaction/process/create/shell
    description: Starts a process with a command interpreter in its command line (cmd /c, sh -c, PowerShell).
    scopes: {static: function}
    att&ck: ['Execution::Command and Scripting Interpreter [T1059]']
    mbc: ['Execution::Command and Scripting Interpreter [E1059]']
  features:
    - and:
      - match: host-interaction/process/create
      - or:
        - string: /\bcmd(\.exe)?\s+\/[ck]\b/i
        - string: /^\/bin\/(ba|da|z)?sh$/
        - string: /\bsh\s+-c\b/
        - string: /powershell/i
---
rule:
  meta:
    name: inject code into another process
    namespace: host-interaction/process/inject
    description: Allocates and writes memory in another process and then starts a thread or APC there.
    scopes: {static: function}
    att&ck: ['Defense Evasion::Process Injection [T1055]']
    mbc: ['Defense Evasion::Process Injection [E1055]']
  features:
    - and:
      - or:
        - api: VirtualAllocEx
        - api: NtAllocateVirtualMemory
        - api: ZwAllocateVirtualMemory
        - api: NtMapViewOfSection
      - or:
        - api: WriteProcessMemory
        - api: NtWriteVirtualMemory
        - api: NtMapViewOfSection
      - or:
        - api: CreateRemoteThread
        - api: CreateRemoteThreadEx
        - api: NtCreateThreadEx
        - api: RtlCreateUserThread
        - api: QueueUserAPC
        - api: NtQueueApcThread
        - api: SetThreadContext
---
rule:
  meta:
    name: hollow a process
    namespace: host-interaction/process/inject/hollowing
    description: Creates a process, unmaps its image, sets the thread context and resumes it.
    scopes: {static: function}
    att&ck: ['Defense Evasion::Process Injection::Process Hollowing [T1055.012]']
    mbc: ['Defense Evasion::Process Injection [E1055]']
  features:
    - and:
      - api: CreateProcess
      - or:
        - api: NtUnmapViewOfSection
        - api: ZwUnmapViewOfSection
      - api: SetThreadContext
      - api: ResumeThread
---
rule:
  meta:
    name: write to process memory on Linux
    namespace: host-interaction/process/inject
    description: Writes into another process with process_vm_writev or ptrace POKE requests.
    scopes: {static: function}
    att&ck: ['Defense Evasion::Process Injection [T1055]']
    mbc: ['Defense Evasion::Process Injection [E1055]']
  features:
    - or:
      - api: process_vm_writev
      - and:
        - api: ptrace
        - or:
          - number: 0x4 = PTRACE_POKETEXT
          - number: 0x5 = PTRACE_POKEDATA
        - number: 0x10 = PTRACE_ATTACH
---
rule:
  meta:
    name: enumerate processes
    namespace: host-interaction/process/list
    description: Walks the process list with Toolhelp, EnumProcesses (directly or resolved at run time) or /proc.
    scopes: {static: function}
    att&ck: ['Discovery::Process Discovery [T1057]']
    mbc: ['Discovery::Process Discovery [E1057]']
  features:
    - or:
      - and:
        - api: CreateToolhelp32Snapshot
        - or:
          - api: Process32First
          - api: Process32FirstW
          - api: Process32Next
      - api: EnumProcesses
      - api: K32EnumProcesses
      - api: NtQuerySystemInformation
      - and:
        - api: GetProcAddress
        - or:
          - string: EnumProcesses
          - string: K32EnumProcesses
          - string: CreateToolhelp32Snapshot
      - and:
        - or:
          - api: opendir
          - api: fdopendir
        - string: /proc
---
rule:
  meta:
    name: terminate process
    namespace: host-interaction/process/terminate
    description: Ends another process.
    scopes: {static: function}
    mbc: ['Process::Terminate Process [C0018]']
  features:
    - or:
      - api: TerminateProcess
      - api: NtTerminateProcess
      - api: kill
---
rule:
  meta:
    name: create thread
    namespace: host-interaction/thread/create
    description: Starts a new thread.
    scopes: {static: function}
    mbc: ['Process::Create Thread [C0038]']
  features:
    - or:
      - api: CreateThread
      - api: _beginthreadex
      - api: pthread_create
---
rule:
  meta:
    name: link function at runtime on Windows
    namespace: linking/runtime-linking
    description: Loads a DLL or finds a module and resolves a function by name at run time.
    scopes: {static: function}
    att&ck: ['Execution::Shared Modules [T1129]']
  features:
    - and:
      - os: windows
      - or:
        - api: LoadLibrary
        - api: LoadLibraryEx
        - api: GetModuleHandle
        - api: GetModuleHandleEx
        - api: LdrLoadDll
        - api: LdrGetDllHandle
      - or:
        - api: GetProcAddress
        - api: LdrGetProcedureAddress
---
rule:
  meta:
    name: link function at runtime on Linux
    namespace: linking/runtime-linking
    description: Opens a shared object and resolves a symbol at run time.
    scopes: {static: function}
    att&ck: ['Execution::Shared Modules [T1129]']
  features:
    - and:
      - api: dlopen
      - api: dlsym
---
rule:
  meta:
    name: access PEB loader data
    namespace: linking/runtime-linking/peb-walk
    description: Reads PEB->Ldr to walk the loaded module list without calling an API, common in shellcode.
    scopes: {static: basic block}
    att&ck: ['Execution::Native API [T1106]']
  features:
    - and:
      - characteristic: peb access
      - or:
        - offset: 0xC = PEB.Ldr (32-bit)
        - offset: 0x18 = PEB.Ldr (64-bit)
---
rule:
  meta:
    name: open registry key
    namespace: host-interaction/registry/open
    description: Opens a registry key.
    scopes: {static: function}
    att&ck: ['Discovery::Query Registry [T1012]']
    mbc: ['Operating System::Registry [C0036]']
  features:
    - or:
      - api: RegOpenKey
      - api: RegOpenKeyEx
      - api: RegOpenCurrentUser
      - api: NtOpenKey
      - api: ZwOpenKey
---
rule:
  meta:
    name: query registry value
    namespace: host-interaction/registry/query
    description: Reads a registry value.
    scopes: {static: function}
    att&ck: ['Discovery::Query Registry [T1012]']
    mbc: ['Operating System::Registry [C0036]']
  features:
    - or:
      - api: RegQueryValue
      - api: RegQueryValueEx
      - api: RegGetValue
      - api: NtQueryValueKey
---
rule:
  meta:
    name: set registry value
    namespace: host-interaction/registry/set
    description: Creates a registry key or writes a registry value.
    scopes: {static: function}
    att&ck: ['Defense Evasion::Modify Registry [T1112]']
    mbc: ['Operating System::Registry [C0036]']
  features:
    - or:
      - api: RegSetValue
      - api: RegSetValueEx
      - api: RegSetKeyValue
      - api: RegCreateKey
      - api: RegCreateKeyEx
      - api: NtSetValueKey
---
rule:
  meta:
    name: reference autorun registry key
    namespace: host-interaction/registry/autorun
    description: Names a Run, RunOnce or Winlogon key that Windows reads at logon. Reading it is common; writing it is how programs persist.
    scopes: {static: function}
    att&ck: ['Discovery::Query Registry [T1012]']
  features:
    - or:
      - string: /\\CurrentVersion\\Run(Once)?(Ex)?\b/i
      - string: /\\CurrentVersion\\Winlogon/i
      - string: /\\CurrentVersion\\Policies\\Explorer\\Run/i
---
rule:
  meta:
    name: persist via Run registry key
    namespace: persistence/registry/run
    description: Writes a registry value in the same function that names an autorun key.
    scopes: {static: function}
    att&ck: ['Persistence::Boot or Logon Autostart Execution::Registry Run Keys / Startup Folder [T1547.001]']
    mbc: ['Persistence::Registry Run Keys / Startup Folder [F0012]']
  features:
    - and:
      - match: reference autorun registry key
      - match: set registry value
---
rule:
  meta:
    name: create or modify Windows service
    namespace: persistence/service
    description: Creates a service or changes how one starts.
    scopes: {static: function}
    att&ck: ['Persistence::Create or Modify System Process::Windows Service [T1543.003]']
  features:
    - or:
      - api: CreateService
      - api: ChangeServiceConfig
      - api: ChangeServiceConfig2
---
rule:
  meta:
    name: schedule task with schtasks
    namespace: persistence/scheduled-tasks
    description: Has a schtasks /create command line.
    scopes: {static: file}
    att&ck: ['Persistence::Scheduled Task/Job::Scheduled Task [T1053.005]']
  features:
    - string: /schtasks(\.exe)?\s+\/create/i
---
rule:
  meta:
    name: persist via cron or systemd
    namespace: persistence/linux
    description: Writes paths of cron tables or systemd unit folders, the usual Linux persistence spots.
    scopes: {static: function}
    att&ck: ['Persistence::Scheduled Task/Job::Cron [T1053.003]', 'Persistence::Create or Modify System Process::Systemd Service [T1543.002]']
  features:
    - and:
      - or:
        - substring: /etc/cron
        - substring: /var/spool/cron
        - substring: /etc/systemd/system
        - substring: /.config/systemd/user
      - or:
        - api: fopen
        - api: open
        - api: openat
        - api: creat
        - api: rename
---
rule:
  meta:
    name: enumerate files on Windows
    namespace: host-interaction/file-system/files/list
    description: Lists a directory with FindFirstFile and FindNextFile.
    scopes: {static: function}
    att&ck: ['Discovery::File and Directory Discovery [T1083]']
    mbc: ['Discovery::File and Directory Discovery [E1083]']
  features:
    - and:
      - or:
        - api: FindFirstFile
        - api: FindFirstFileEx
        - api: NtQueryDirectoryFile
      - or:
        - api: FindNextFile
        - api: NtQueryDirectoryFile
---
rule:
  meta:
    name: enumerate files on Linux
    namespace: host-interaction/file-system/files/list
    description: Lists a directory with opendir and readdir, or scandir, nftw and fts.
    scopes: {static: function}
    att&ck: ['Discovery::File and Directory Discovery [T1083]']
    mbc: ['Discovery::File and Directory Discovery [E1083]']
  features:
    - or:
      - and:
        - or:
          - api: opendir
          - api: fdopendir
        - or:
          - api: readdir
          - api: readdir64
      - api: scandir
      - api: nftw
      - api: fts_read
---
rule:
  meta:
    name: read file on Windows
    namespace: host-interaction/file-system/read
    description: Opens and reads a file.
    scopes: {static: function}
    mbc: ['File System::Read File [C0051]']
  features:
    - and:
      - os: windows
      - or:
        - api: ReadFile
        - api: NtReadFile
        - api: _read
        - api: fread
---
rule:
  meta:
    name: read file on Linux
    namespace: host-interaction/file-system/read
    description: Opens a file and reads from it.
    scopes: {static: function}
    mbc: ['File System::Read File [C0051]']
  features:
    - and:
      - or:
        - os: linux
        - os: macos
        - os: freebsd
      - or:
        - api: open
        - api: open64
        - api: openat
        - api: fopen
        - api: fopen64
      - or:
        - api: read
        - api: fread
        - api: fgets
        - api: getline
---
rule:
  meta:
    name: write file
    namespace: host-interaction/file-system/write
    description: Writes to a file it opened or created.
    scopes: {static: function}
    mbc: ['File System::Writes File [C0052]']
  features:
    - or:
      - and:
        - or:
          - api: CreateFile
          - api: NtCreateFile
        - or:
          - api: WriteFile
          - api: NtWriteFile
      - and:
        - or:
          - api: fopen
          - api: fopen64
          - api: open
          - api: creat
          - api: openat
        - or:
          - api: fwrite
          - api: fputs
          - api: fprintf
          - api: write
---
rule:
  meta:
    name: delete file
    namespace: host-interaction/file-system/delete
    description: Deletes a file.
    scopes: {static: function}
    att&ck: ['Defense Evasion::Indicator Removal::File Deletion [T1070.004]']
    mbc: ['File System::Delete File [C0047]']
  features:
    - or:
      - api: DeleteFile
      - api: NtDeleteFile
      - api: unlink
      - api: unlinkat
      - api: remove
---
rule:
  meta:
    name: get hostname
    namespace: host-interaction/os/hostname
    description: Reads the computer name.
    scopes: {static: function}
    att&ck: ['Discovery::System Information Discovery [T1082]']
    mbc: ['Discovery::System Information Discovery [E1082]']
  features:
    - or:
      - api: GetComputerName
      - api: GetComputerNameEx
      - api: gethostname
---
rule:
  meta:
    name: get OS version
    namespace: host-interaction/os/version
    description: Reads the operating system version.
    scopes: {static: function}
    att&ck: ['Discovery::System Information Discovery [T1082]']
    mbc: ['Discovery::System Information Discovery [E1082]']
  features:
    - or:
      - api: GetVersion
      - api: GetVersionEx
      - api: RtlGetVersion
      - api: VerifyVersionInfo
      - api: uname
---
rule:
  meta:
    name: get session user name
    namespace: host-interaction/session/user
    description: Reads the name of the logged in user.
    scopes: {static: function}
    att&ck: ['Discovery::System Owner/User Discovery [T1033]']
  features:
    - or:
      - api: GetUserName
      - api: GetUserNameEx
      - api: getlogin
      - api: getlogin_r
      - api: getpwuid
      - api: getpwuid_r
---
rule:
  meta:
    name: query environment variable
    namespace: host-interaction/environment-variable
    description: Reads an environment variable.
    scopes: {static: function}
    mbc: ['Operating System::Environment Variable [C0034]']
  features:
    - or:
      - api: GetEnvironmentVariable
      - api: ExpandEnvironmentStrings
      - api: getenv
      - api: secure_getenv
---
rule:
  meta:
    name: get network configuration
    namespace: host-interaction/network/config
    description: Lists network adapters or interface addresses.
    scopes: {static: function}
    att&ck: ['Discovery::System Network Configuration Discovery [T1016]']
  features:
    - or:
      - api: GetAdaptersInfo
      - api: GetAdaptersAddresses
      - api: GetIpAddrTable
      - api: getifaddrs
---
rule:
  meta:
    name: capture screenshot
    namespace: collection/screenshot
    description: Copies the screen into a bitmap with BitBlt from a screen device context.
    scopes: {static: function}
    att&ck: ['Collection::Screen Capture [T1113]']
    mbc: ['Collection::Screen Capture [E1113]']
  features:
    - and:
      - api: BitBlt
      - or:
        - api: GetDC
        - api: GetWindowDC
        - api: CreateDC
      - api: CreateCompatibleBitmap
---
rule:
  meta:
    name: log keystrokes via polling
    namespace: collection/keylog
    description: Polls key state in a loop.
    scopes: {static: function}
    att&ck: ['Collection::Input Capture::Keylogging [T1056.001]']
    mbc: ['Collection::Keylogging [F0002]']
  features:
    - and:
      - characteristic: loop
      - or:
        - api: GetAsyncKeyState
        - api: GetKeyState
        - api: GetKeyboardState
---
rule:
  meta:
    name: log keystrokes via hook
    namespace: collection/keylog
    description: Installs a low level keyboard hook (WH_KEYBOARD_LL) or keyboard hook (WH_KEYBOARD).
    scopes: {static: function}
    att&ck: ['Collection::Input Capture::Keylogging [T1056.001]']
    mbc: ['Collection::Keylogging [F0002]']
  features:
    - and:
      - api: SetWindowsHookEx
      - or:
        - number: 0xD = WH_KEYBOARD_LL
        - number: 0x2 = WH_KEYBOARD
---
rule:
  meta:
    name: read clipboard data
    namespace: collection/clipboard
    description: Opens the clipboard and reads its data.
    scopes: {static: function}
    att&ck: ['Collection::Clipboard Data [T1115]']
  features:
    - and:
      - api: OpenClipboard
      - api: GetClipboardData
---
rule:
  meta:
    name: enable SeDebugPrivilege
    namespace: host-interaction/process/modify/privilege
    description: Looks up SeDebugPrivilege and adjusts the process token, which allows opening any process.
    scopes: {static: function}
    att&ck: ['Privilege Escalation::Access Token Manipulation [T1134]']
  features:
    - and:
      - api: AdjustTokenPrivileges
      - or:
        - string: SeDebugPrivilege
        - api: LookupPrivilegeValue
---
rule:
  meta:
    name: access LSASS memory
    namespace: collection/credentials/lsass
    description: Names lsass.exe and opens or dumps a process, the usual way to read cached credentials.
    scopes: {static: function}
    att&ck: ['Credential Access::OS Credential Dumping::LSASS Memory [T1003.001]']
  features:
    - and:
      - string: /lsass(\.exe)?/i
      - or:
        - api: OpenProcess
        - api: MiniDumpWriteDump
        - api: NtOpenProcess
---
rule:
  meta:
    name: reference browser credential stores
    namespace: collection/credentials/browser
    description: Names files where browsers keep saved passwords and cookies.
    scopes: {static: file}
    att&ck: ['Credential Access::Credentials from Password Stores::Credentials from Web Browsers [T1555.003]']
  features:
    - 2 or more:
      - substring: Login Data
      - substring: logins.json
      - substring: key4.db
      - substring: Cookies
      - string: /Google\\Chrome\\User Data/i
      - string: /Mozilla\\Firefox\\Profiles/i
---
rule:
  meta:
    name: reference SSH private keys
    namespace: collection/credentials/ssh
    description: Names default SSH private key files.
    scopes: {static: file}
    att&ck: ['Credential Access::Unsecured Credentials::Private Keys [T1552.004]']
  features:
    - or:
      - substring: .ssh/id_rsa
      - substring: .ssh/id_ed25519
      - substring: .ssh/id_ecdsa
---
rule:
  meta:
    name: delete volume shadow copies
    namespace: impact/inhibit-system-recovery
    description: Has a command line that deletes Windows shadow copies or disables recovery.
    scopes: {static: file}
    att&ck: ['Impact::Inhibit System Recovery [T1490]']
  features:
    - or:
      - string: /vssadmin(\.exe)?\s+delete\s+shadows/i
      - string: /wmic(\.exe)?\s+shadowcopy\s+delete/i
      - string: /bcdedit(\.exe)?\s+\/set\s+\{default\}\s+recoveryenabled\s+no/i
      - string: /wbadmin(\.exe)?\s+delete\s+catalog/i
---
rule:
  meta:
    name: shut down or reboot system
    namespace: host-interaction/os/shutdown
    description: Shuts the machine down or reboots it.
    scopes: {static: function}
    att&ck: ['Impact::System Shutdown/Reboot [T1529]']
  features:
    - or:
      - api: ExitWindowsEx
      - api: InitiateSystemShutdown
      - api: InitiateSystemShutdownEx
      - api: NtShutdownSystem
      - api: reboot
---
rule:
  meta:
    name: initialize Winsock
    namespace: communication/socket/winsock
    description: Starts the Windows sockets library.
    scopes: {static: function}
    mbc: ['Communication::Socket Communication [C0001]']
  features:
    - api: WSAStartup
---
rule:
  meta:
    name: create socket
    namespace: communication/socket/create
    description: Creates a network socket.
    scopes: {static: function}
    mbc: ['Communication::Socket Communication [C0001]']
  features:
    - or:
      - api: socket
      - api: WSASocket
---
rule:
  meta:
    name: connect to remote host
    namespace: communication/socket/connect
    description: Connects a socket to an address.
    scopes: {static: function}
    att&ck: ['Command and Control::Non-Application Layer Protocol [T1095]']
    mbc: ['Communication::Socket Communication [C0001]']
  features:
    - or:
      - api: connect
      - api: WSAConnect
---
rule:
  meta:
    name: send data over socket
    namespace: communication/socket/send
    description: Sends data on a socket.
    scopes: {static: function}
    mbc: ['Communication::Socket Communication [C0001]']
  features:
    - or:
      - api: send
      - api: sendto
      - api: WSASend
      - api: sendmsg
---
rule:
  meta:
    name: receive data over socket
    namespace: communication/socket/receive
    description: Receives data on a socket.
    scopes: {static: function}
    mbc: ['Communication::Socket Communication [C0001]']
  features:
    - or:
      - api: recv
      - api: recvfrom
      - api: WSARecv
      - api: recvmsg
---
rule:
  meta:
    name: listen for incoming connections
    namespace: communication/socket/listen
    description: Binds a socket and accepts connections, which makes the program a server.
    scopes: {static: function}
    mbc: ['Communication::Socket Communication [C0001]']
  features:
    - and:
      - api: bind
      - or:
        - api: listen
        - api: accept
---
rule:
  meta:
    name: resolve DNS
    namespace: communication/dns
    description: Resolves a host name.
    scopes: {static: function}
    mbc: ['Communication::DNS Communication [C0011]']
  features:
    - or:
      - api: getaddrinfo
      - api: GetAddrInfoW
      - api: gethostbyname
      - api: DnsQuery_A
      - api: DnsQuery_W
      - api: res_query
---
rule:
  meta:
    name: send HTTP request
    namespace: communication/http/client
    description: Uses WinINet or WinHTTP, or writes an HTTP request line to a socket it connected.
    scopes: {static: function}
    att&ck: ['Command and Control::Application Layer Protocol::Web Protocols [T1071.001]']
    mbc: ['Communication::HTTP Communication [C0002]']
  features:
    - or:
      - api: InternetOpenUrl
      - api: HttpSendRequest
      - api: HttpOpenRequest
      - api: WinHttpSendRequest
      - api: WinHttpOpenRequest
      - api: curl_easy_perform
      - and:
        - or:
          - match: communication/socket/send
          - match: communication/socket/connect
        - string: /^(GET|POST|PUT|HEAD|DELETE) \S+ HTTP\/1\.[01]/
---
rule:
  meta:
    name: download file from URL
    namespace: communication/http/download
    description: Downloads a URL straight to a file.
    scopes: {static: function}
    att&ck: ['Command and Control::Ingress Tool Transfer [T1105]']
    mbc: ['Communication::HTTP Communication [C0002]']
  features:
    - or:
      - api: URLDownloadToFile
      - api: URLDownloadToCacheFile
      - and:
        - api: curl_easy_setopt
        - api: fwrite
---
rule:
  meta:
    name: contain URL with a raw IP address
    namespace: communication/c2/hardcoded-ip
    description: Contains an http(s) URL whose host is an IPv4 address rather than a name.
    scopes: {static: file}
    att&ck: ['Command and Control::Application Layer Protocol::Web Protocols [T1071.001]']
  features:
    - string: /https?:\/\/(\d{1,3}\.){3}\d{1,3}(:\d+)?(\/|$)/
---
rule:
  meta:
    name: reference Tor onion address
    namespace: communication/c2/tor
    description: Contains a .onion host name.
    scopes: {static: file}
    att&ck: ['Command and Control::Proxy::Multi-hop Proxy [T1090.003]']
  features:
    - string: /\b[a-z2-7]{16}(?:[a-z2-7]{40})?\.onion\b/
---
rule:
  meta:
    name: create reverse shell on Linux
    namespace: communication/c2/shell
    description: Connects a socket, duplicates it over stdin, stdout and stderr, and executes a shell.
    scopes: {static: function}
    att&ck: ['Execution::Command and Scripting Interpreter::Unix Shell [T1059.004]']
    mbc: ['Command and Control::C2 Communication [B0030]']
  features:
    - and:
      - match: communication/socket/connect
      - count(api(dup2)): 2 or more
      - match: host-interaction/process/create
---
rule:
  meta:
    name: create pipe-backed shell on Windows
    namespace: communication/c2/shell
    description: Creates pipes and starts a process with redirected standard handles, the shape of a remote shell.
    scopes: {static: function}
    att&ck: ['Execution::Command and Scripting Interpreter::Windows Command Shell [T1059.003]']
    mbc: ['Command and Control::C2 Communication [B0030]']
  features:
    - and:
      - api: CreatePipe
      - api: CreateProcess
      - or:
        - api: PeekNamedPipe
        - match: communication/socket
---
rule:
  meta:
    name: contain an embedded PE file
    namespace: executable/pe/embedded
    description: Has a complete MZ/PE header somewhere after the start of the file.
    scopes: {static: file}
    att&ck: ['Defense Evasion::Obfuscated Files or Information::Embedded Payloads [T1027.009]']
  features:
    - characteristic: embedded pe
---
rule:
  meta:
    name: allocate or change RWX memory
    namespace: host-interaction/process/memory/rwx
    description: Asks for memory that is writable and executable at once (PAGE_EXECUTE_READWRITE or PROT_READ|PROT_WRITE|PROT_EXEC).
    scopes: {static: basic block}
    att&ck: ['Defense Evasion::Reflective Code Loading [T1620]']
    mbc: ['Memory::Allocate Memory [C0007]']
  features:
    - or:
      - and:
        - or:
          - api: VirtualAlloc
          - api: VirtualAllocEx
          - api: VirtualProtect
          - api: VirtualProtectEx
          - api: NtAllocateVirtualMemory
          - api: NtProtectVirtualMemory
        - number: 0x40 = PAGE_EXECUTE_READWRITE
      - and:
        - or:
          - api: mmap
          - api: mprotect
        - number: 0x7 = PROT_READ | PROT_WRITE | PROT_EXEC
---
rule:
  meta:
    name: parse PE header
    namespace: load-code/pe
    description: Checks for both the MZ and the PE signatures. Loaders and packers do this before mapping an image by hand, and so do C runtimes that inspect their own image, so it is informational.
    scopes: {static: function}
  features:
    - and:
      - number: 0x5A4D = IMAGE_DOS_SIGNATURE
      - number: 0x4550 = IMAGE_NT_SIGNATURE
`;
