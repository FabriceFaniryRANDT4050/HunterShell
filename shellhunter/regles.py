"""Signatures, shellcodes et marqueurs."""
import re


# (nom, score, expression régulière)
RULES = [(n, s, re.compile(p, re.I)) for n, s, p in [
    # --- 1. Shells & Reverse Shells système (Bash, Zsh, Sh, Netcat, Socat, OpenSSL, Telnet, AWK) ---
    ("Reverse shell /dev/tcp", 90, rb"/dev/(tcp|udp)/[\w.$\-{}]+/[\w$]+"),
    ("Netcat avec exécution de shell", 85, rb"\bn(c|cat|etcat)\b[^\n]{0,80}\s-[a-z]*[ec]\s+['\"]?(/bin/|cmd|powershell|(ba)?sh\b)"),
    ("Reverse shell par FIFO", 90, rb"mkfifo\s+\S+.{0,120}?\|\s*(/bin/)?(ba)?sh\b.{0,120}?\b(nc|ncat|openssl)\b"),
    ("Reverse shell OpenSSL chiffré", 90, rb"mkfifo\s+\S+.{0,150}?\bopenssl\s+s_client\b.{0,100}?-connect\b"),
    ("Reverse shell Telnet", 85, rb"telnet\s+[\w.\-]+\s+\d+\s*\|\s*(/bin/)?(ba)?sh\s*\|\s*telnet"),
    ("Reverse shell AWK", 85, rb"\bawk\b.{0,120}?/inet/(tcp|udp)/\d+/[\w.\-]+/\d+"),
    ("Shell interactif redirigé", 75, rb"\b(ba|z)?sh\s+-i\s*[0-9]?>&"),
    ("Socat avec exécution", 85, rb"\bsocat\b[^\n]{0,120}\bexec:"),

    # --- 2. Langages interprétés & Web (Python, PHP, Perl, Ruby, Node.js, Lua) ---
    ("Python : socket + shell", 85, rb"socket\.socket\(.{0,400}?(os\.dup2|pty\.spawn|subprocess\.(call|Popen|run))"),
    ("Python : ctypes / injection mémoire", 80, rb"ctypes\.(windll|cdll|CDLL).{0,300}?(VirtualAlloc|RtlMoveMemory|CreateThread|mmap)"),
    ("PHP : socket + exécution", 85, rb"fsockopen\s*\(.{0,300}?\b(exec|shell_exec|system|passthru|proc_open)\s*\("),
    ("Perl/Ruby reverse shell", 80, rb"(use\s+Socket.{0,300}?exec\s*\(?\s*['\"]/bin/|TCPSocket\.(new|open).{0,200}?(exec|/bin/))"),
    ("Node.js : child_process + socket", 85, rb"require\s*\(\s*['\"]child_process['\"]\s*\).{0,300}?require\s*\(\s*['\"]net['\"]\s*\)"),
    ("Lua : socket + os.execute", 80, rb"require\s*\(\s*['\"]socket['\"]\s*\).{0,250}?os\.execute"),

    # --- 3. Langages compilés & modernes (Go, Rust, C/C++, C#, Java/Kotlin, Swift) ---
    ("Go : net.Dial + os/exec", 85, rb"net\.Dial\s*\(.{0,400}?exec\.Command\s*\("),
    ("Rust : TcpStream + Command", 85, rb"TcpStream::connect.{0,400}?(Command::new|AsRawFd|from_raw_fd)"),
    ("C/C++ : socket/connect + dup2/execve", 85, rb"\bconnect\s*\(.{0,500}?\bdup2\s*\(.{0,300}?\b(execve|execl|system|CreateProcess)\s*\("),
    ("C#/.NET : TcpClient + Process", 85, rb"(TcpClient|Socket)\s*\(.{0,500}?(ProcessStartInfo|Process\.Start)"),
    ("Java/Kotlin : Socket + ProcessBuilder/Runtime", 85, rb"(new\s+Socket|SocketChannel\.open).{0,500}?(ProcessBuilder|Runtime\.getRuntime\(\)\.exec)"),

    # --- 4. Scripts Windows : PowerShell, VBScript, JScript, Batch, WMI, HTA ---
    ("PowerShell TCPClient", 80, rb"Net\.Sockets\.TCPClient"),
    ("PowerShell encodé/caché", 65, rb"powershell(\.exe)?[^\n]{0,100}\s-(enc|encodedcommand|e|w\s+hidden|windowstyle\s+hidden)\b"),
    ("Contournement AMSI PowerShell", 85, rb"AmsiUtils|amsiInitFailed|AmsiScanBuffer"),
    ("PowerShell : réflexion mémoire", 75, rb"System\.Runtime\.InteropServices\.Marshal|GetDelegateForFunctionPointer"),
    ("VBScript/JScript : WScript.Shell + exécution", 80, rb"(CreateObject|new\s+ActiveXObject)\s*\(\s*['\"]WScript\.Shell['\"]\s*\).{0,250}?\.(Run|Exec)\b"),
    ("VBScript/JScript : téléchargement XMLHTTP/ADODB", 80, rb"(MSXML2\.(Server)?XMLHTTP|WinHttp\.WinHttpRequest).{0,300}?ADODB\.Stream"),
    ("HTA : exécution de script embarqué", 75, rb"<HTA:APPLICATION[\s\S]{0,600}?(WScript\.Shell|powershell|cmd\.exe)"),
    ("Batch : obfuscation par variables d'environnement", 65, rb"(%[a-zA-Z0-9_]+:~-?\d+,-?\d+%){4,}"),
    ("LOLBin : exécution distante (mshta/rundll32/regsvr32)", 80,
     rb"\b(mshta|rundll32|regsvr32|certutil|bitsadmin)(\.exe)?\b[^\n]{0,120}?(http|https|javascript:|vbscript:|scrobj\.dll)"),
    ("Téléchargement furtif certutil/bitsadmin", 75, rb"\b(certutil\s+-urlcache\s+-split\s+-f|bitsadmin\s+/transfer)\b"),
    ("Téléchargement puis exécution", 70, rb"(curl|wget)\s[^\n|;]{0,200}\|\s*(sudo\s+)?(ba)?sh\b|IEX\s*\(.{0,100}?DownloadString"),

    # --- 5. Webshells & Macros Office (VBA) ---
    ("Webshell PHP", 85, rb"\b(eval|assert|system|exec|shell_exec|passthru)\s*\(\s*(base64_decode\s*\()?\s*\$_(GET|POST|REQUEST|COOKIE)"),
    ("Webshell PHP (preg_replace / create_function)", 85, rb"\b(preg_replace\s*\(\s*['\"].*?/e['\"]|create_function\s*\()"),
    ("Webshell PHP par variables dynamiques", 75, rb"\$[a-zA-Z_]\w*\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)"),
    ("Webshell JSP / ASPX", 85, rb"Runtime\.getRuntime\(\)\.exec\s*\(\s*request\.getParameter|ProcessStartInfo.{0,200}?Request\["),
    ("Exécution de code encodé", 60, rb"(eval|exec)\s*\(\s*(base64\.b64decode|base64_decode|gzinflate|atob|zlib\.decompress)"),
    ("Macro VBA : exécution automatique + Shell/WScript", 85,
     rb"\b(AutoOpen|Auto_Open|Document_Open|Workbook_Open)\b[\s\S]{0,800}?\b(Shell|WScript\.Shell|CreateObject|powershell|cmd\.exe)\b"),

    # --- 6. Frameworks C2, Mobile, PDF & Post-exploitation ---
    ("Charge Meterpreter/Metasploit", 90, rb"meterpreter|com[./]metasploit[./]stage|ReflectiveLoader"),
    ("Java/Android : exécution de shell", 45, rb"Ljava/lang/Runtime;.{0,2000}?/system/bin/sh"),
    ("Chargement dynamique de code Android", 25, rb"DexClassLoader"),
    ("API d'injection Windows (texte)", 60, rb"VirtualAllocEx.{0,3000}?(WriteProcessMemory|CreateRemoteThread)"),
    ("Ajout de tâche planifiée / Cron suspect", 65, rb"(\bschtasks\s+/create\b|\bcrontab\b.{0,80}?(curl|wget|/dev/tcp))"),
    ("Désactivation défense / pare-feu", 75, rb"(Set-MpPreference\s+-DisableRealtimeMonitoring|netsh\s+advfirewall\s+set\s+allprofiles\s+state\s+off)"),
    ("PDF : lancement de programme", 70, rb"/Launch\b"),
    ("PDF : JavaScript", 35, rb"/(JavaScript|JS)\b\s*[(<\d]"),
    ("PDF : action automatique", 15, rb"/(OpenAction|AA)\b"),
    ("Permission Android sensible", 15, rb"android\.permission\.(SEND_SMS|READ_SMS|RECORD_AUDIO|BIND_ACCESSIBILITY_SERVICE|REQUEST_INSTALL_PACKAGES)"),
]]


# Structures de shellcode (octets bruts : casse stricte)
SHELLCODE = [(n, s, re.compile(p)) for n, s, p in [
    ("Shikata Ga Nai (décodeur XOR polymorphe)", 85,
     rb"\xd9\x74\x24\xf4(?=[\s\S]{0,20}?[\x58-\x5f])(?=[\s\S]{0,32}?\x31[\x40-\x7f])"),
    ("Encodeur Metasploit call4_dword_xor", 80,
     rb"\x29\xc9\x83\xe9[\x00-\xff]\xe8\xff\xff\xff\xff\xc0\x5e\x81\x76\x0e"),
    ("Encodeur alphanumérique (alpha_mixed / alpha_upper)", 70,
     rb"\x89\xe5\xd9\xee\xd9\x75\xf4\x58\x50\x59\x49\x49"),
    ("Décodeur XOR x64", 80, rb"\x48\x8d\x05\xef\xff\xff\xff[\s\S]{0,4}?\x48\x31"),
    ("Décodeur XOR jmp/call/pop", 75,
     rb"\xeb[\x08-\x30][\x58-\x5f][\s\S]{0,12}?[\x30\x31\x80][\s\S]{1,6}?\xe2[\x80-\xff][\s\S]{0,8}?\xe8[\s\S]\xff\xff\xff"),
    ("GetPC call+4 (encodeur)", 60, rb"\xe8\xff\xff\xff\xff\xc0"),
    ("Amorce de shellcode Windows (block_api)", 85,
     rb"\xfc\xe8[\x82\x89\x8f]\x00\x00\x00|\xfc\x48\x83\xe4\xf0\xe8"),
    ("Shellcode Windows Bind TCP (ws2_32)", 80, rb"\x68\x33\x32\x00\x00\x68\x77\x73\x32\x5f"),
    ("Egg Hunter Windows (NtDisplayString / SEH)", 75, rb"\x66\x81\xca\xff\x0f\x42\x52\x6a\x02\x58\xcd\x2e"),
    ("Résolution d'API par hachage ROR13", 70, rb"\xc1\xcf\x0d\x01\xc7|\x41\xc1\xc9\x0d\x41\x01\xc1"),
    ("Shellcode Linux execve /bin/sh", 80, rb"\x68//sh\x68/bin|\x48[\xb8-\xbf]/bin/(/sh|sh\x00)(?=[\s\S]{0,32}?\x0f\x05)"),
    ("Shellcode ARM/Android execve /bin/sh", 80, rb"\x01\x30\x8f\xe2\x13\xff\x2f\xe1.{0,32}?\x0b\x27\x01\xdf"),
    ("Accès au PEB (indice faible)", 20, rb"\x64\xa1\x30\x00\x00\x00"),
    ("Traîneau NOP", 25, rb"\x90{32,}"),
]]


# Textes connus recherchés sous un chiffrement XOR ou inversé
MARKERS = [
    b"This program cannot be run", b"/dev/tcp/", b"/system/bin/sh", b"/bin/sh -i",
    b"cmd.exe /c", b"powershell -", b"socket.socket", b"meterpreter",
    b"VirtualAlloc", b"CreateRemoteThread", b"WSAStartup",
    b"Invoke-Expression", b"DownloadString", b"FromBase64String",
    b"amsiInitFailed", b"WScript.Shell", b"cmd.exe", b"/bin/bash",
    b"shell_exec", b"passthru", b"DexClassLoader", b"ProcessStartInfo",
    b"exec.Command", b"TcpStream::connect", b"ADODB.Stream"
]


DOUBLE_EXT_RX = re.compile(
    r"\.(pdf|jpg|jpeg|png|gif|docx?|xlsx?|pptx?|txt)\.(exe|bat|cmd|vbs|ps1|js|scr|apk|sh|elf|com|pif|hta|jar)$",
    re.I
)


B64 = re.compile(rb"[A-Za-z0-9+/]{24,}={0,2}")


HEX = re.compile(rb"(?:(?:\\x|0x)?[0-9a-fA-F]{2}[, ]?){20,}")


WIDE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
