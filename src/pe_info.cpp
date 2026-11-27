#include "pe_info.h"
#include <fstream>
#include <cstring>

namespace aco {

PeBinaryInfo ParsePeBinaryInfo(const std::string& exePath) {
    PeBinaryInfo out;
    out.path = exePath;

    std::ifstream f(std::filesystem::path(Utf8ToWide(exePath)), std::ios::binary | std::ios::ate);
    if (!f) return out;

    out.fileSize = static_cast<uint64_t>(f.tellg());
    f.seekg(0, std::ios::beg);

    IMAGE_DOS_HEADER dos{};
    if (!f.read(reinterpret_cast<char*>(&dos), sizeof(dos))) return out;
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) return out;

    f.seekg(dos.e_lfanew, std::ios::beg);
    uint32_t sig = 0;
    if (!f.read(reinterpret_cast<char*>(&sig), sizeof(sig)) || sig != IMAGE_NT_SIGNATURE)
        return out;

    IMAGE_FILE_HEADER fh{};
    if (!f.read(reinterpret_cast<char*>(&fh), sizeof(fh))) return out;

    out.timeDateStamp = fh.TimeDateStamp;

    std::vector<uint8_t> optBuf(fh.SizeOfOptionalHeader);
    if (!optBuf.empty() && !f.read(reinterpret_cast<char*>(optBuf.data()), optBuf.size()))
        return out;

    if (optBuf.size() >= sizeof(IMAGE_OPTIONAL_HEADER64)) {
        auto* opt64 = reinterpret_cast<const IMAGE_OPTIONAL_HEADER64*>(optBuf.data());
        if (opt64->Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            out.sizeOfImage = opt64->SizeOfImage;
            out.entryPointRva = opt64->AddressOfEntryPoint;
        }
    } else if (optBuf.size() >= sizeof(IMAGE_OPTIONAL_HEADER32)) {
        auto* opt32 = reinterpret_cast<const IMAGE_OPTIONAL_HEADER32*>(optBuf.data());
        if (opt32->Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
            out.sizeOfImage = opt32->SizeOfImage;
            out.entryPointRva = opt32->AddressOfEntryPoint;
        }
    }

    for (uint16_t i = 0; i < fh.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER sh{};
        if (!f.read(reinterpret_cast<char*>(&sh), sizeof(sh))) break;
        PeSectionInfo sec;
        char nameBuf[9]{};
        std::memcpy(nameBuf, sh.Name, 8);
        sec.name = nameBuf;
        sec.virtualAddress = sh.VirtualAddress;
        sec.virtualSize = sh.Misc.VirtualSize;
        sec.rawSize = sh.SizeOfRawData;
        sec.characteristics = sh.Characteristics;
        out.sections.push_back(std::move(sec));
    }

    out.valid = true;
    return out;
}

} // namespace aco
