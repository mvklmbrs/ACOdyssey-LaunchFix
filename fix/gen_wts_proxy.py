import struct
import os

SYS_DLL = r"C:\Windows\System32\wtsapi32.dll"
OUT_DIR = os.path.dirname(os.path.abspath(__file__))

def read_exports(path):
    data = open(path, "rb").read()
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    optsz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    exp_rva, exp_sz = struct.unpack_from("<II", data, e_lfanew + 24 + 112)
    sec_off = e_lfanew + 24 + optsz
    secs = []
    for i in range(nsec):
        s = struct.unpack_from("<8sIIII", data, sec_off + i * 40)
        secs.append((s[2], max(s[1], s[3]), s[4]))

    def r2o(r):
        for va, sz, raw in secs:
            if va <= r < va + sz:
                return raw + (r - va)
        return None

    eo = r2o(exp_rva)
    nfuncs, nnames, af, an, ao = struct.unpack_from("<IIIII", data, eo + 20)
    n_o = r2o(an)
    names = []
    for i in range(nnames):
        nr = struct.unpack_from("<I", data, n_o + i * 4)[0]
        no = r2o(nr)
        nm = data[no : data.index(b"\x00", no)].decode("ascii")
        names.append(nm)
    return names

def main():
    names = read_exports(SYS_DLL)
    print(f"Found {len(names)} exports in {SYS_DLL}")

    # 1. Header with names & table declaration
    with open(os.path.join(OUT_DIR, "wts_exports.h"), "w", encoding="utf-8") as f:
        f.write("#pragma once\n#include <cstddef>\n\n")
        f.write(f"static constexpr size_t kWtsExportCount = {len(names)};\n")
        f.write('extern "C" void* g_wts_procs[kWtsExportCount];\n')
        f.write("static const char* const kWtsExportNames[kWtsExportCount] = {\n")
        for nm in names:
            f.write(f'    "{nm}",\n')
        f.write("};\n")

    # 2. MASM x64 jump stubs with 100% loader-lock-safe lazy loading
    with open(os.path.join(OUT_DIR, "wts_exports.asm"), "w", encoding="utf-8") as f:
        f.write("EXTERN g_wts_procs : QWORD\n")
        f.write("EXTERN EnsureRealWtsLoaded : PROC\n\n")
        f.write(".code\n\n")
        f.write("wts_lazy_resolve PROC\n")
        f.write("    push r11\n")
        f.write("    push rcx\n")
        f.write("    push rdx\n")
        f.write("    push r8\n")
        f.write("    push r9\n")
        f.write("    sub rsp, 96\n")
        f.write("    movdqu xmmword ptr [rsp + 32], xmm0\n")
        f.write("    movdqu xmmword ptr [rsp + 48], xmm1\n")
        f.write("    movdqu xmmword ptr [rsp + 64], xmm2\n")
        f.write("    movdqu xmmword ptr [rsp + 80], xmm3\n")
        f.write("    call EnsureRealWtsLoaded\n")
        f.write("    movdqu xmm0, xmmword ptr [rsp + 32]\n")
        f.write("    movdqu xmm1, xmmword ptr [rsp + 48]\n")
        f.write("    movdqu xmm2, xmmword ptr [rsp + 64]\n")
        f.write("    movdqu xmm3, xmmword ptr [rsp + 80]\n")
        f.write("    add rsp, 96\n")
        f.write("    pop r9\n")
        f.write("    pop r8\n")
        f.write("    pop rdx\n")
        f.write("    pop rcx\n")
        f.write("    pop r11\n")
        f.write("    lea rax, g_wts_procs\n")
        f.write("    mov rax, qword ptr [rax + r11]\n")
        f.write("    jmp rax\n")
        f.write("wts_lazy_resolve ENDP\n\n")
        for i, nm in enumerate(names):
            f.write(f"PUBLIC proxy_{nm}\n")
            f.write(f"proxy_{nm} PROC\n")
            f.write(f"    mov rax, qword ptr [g_wts_procs + {i * 8}]\n")
            f.write(f"    test rax, rax\n")
            f.write(f"    jz lazy_{nm}\n")
            f.write(f"    jmp rax\n")
            f.write(f"lazy_{nm}:\n")
            f.write(f"    mov r11d, {i * 8}\n")
            f.write(f"    jmp wts_lazy_resolve\n")
            f.write(f"proxy_{nm} ENDP\n\n")
        f.write("END\n")

    # 3. Module definition file (.def)
    with open(os.path.join(OUT_DIR, "wts_exports.def"), "w", encoding="utf-8") as f:
        f.write("LIBRARY wtsapi32\nEXPORTS\n")
        for nm in names:
            f.write(f"    {nm}=proxy_{nm}\n")

    print("Generated wts_exports.h, wts_exports.asm, wts_exports.def")

if __name__ == "__main__":
    main()
