#pragma once

// Compiled into each native Windows probe so the registry and the driver loader
// both use the requested architecture.
#include <vfw.h>
#include <algorithm>
#include <array>
#include <cwchar>
#include <string>
#include <vector>

namespace VfwProbe {

class Codec {
public:
    Codec(DWORD fourcc, int mode) : handle(ICOpen(ICTYPE_VIDEO, fourcc, mode)) {}
    ~Codec() { if (handle) ICClose(handle); }
    Codec(const Codec &) = delete;
    Codec &operator=(const Codec &) = delete;
    HIC handle;
};

inline bool losslessFrame(DWORD fourcc)
{
    Codec encoder(fourcc, ICMODE_COMPRESS);
    if (!encoder.handle) return false;
    BITMAPINFOHEADER input{};
    input.biSize = sizeof(input);
    input.biWidth = 32;
    input.biHeight = 16;
    input.biPlanes = 1;
    input.biBitCount = 24;
    input.biCompression = BI_RGB;
    std::array<BYTE, 32 * 16 * 3> original{}, decoded{};
    input.biSizeImage = original.size();
    for (size_t i = 0; i < original.size(); ++i)
        original[i] = static_cast<BYTE>(i * 17 + i / 31);

    const auto size = ICCompressGetFormatSize(encoder.handle, &input);
    if (size < sizeof(input) || size > 65536) return false;
    std::vector<BYTE> formatBuffer(size);
    auto *format = reinterpret_cast<BITMAPINFOHEADER *>(formatBuffer.data());
    if (ICCompressGetFormat(encoder.handle, &input, format) != ICERR_OK || format->biCompression != fourcc)
        return false;
    const auto maximum = ICCompressGetSize(encoder.handle, &input, format);
    if (!maximum || maximum > 4 * 1024 * 1024) return false;
    std::vector<BYTE> compressed(maximum);
    DWORD chunk{}, flags{};
    if (ICCompressBegin(encoder.handle, &input, format) != ICERR_OK) return false;
    const auto encoded = ICCompress(encoder.handle, ICCOMPRESS_KEYFRAME, format, compressed.data(), &input,
                                    original.data(), &chunk, &flags, 0, 0, ICQUALITY_DEFAULT, nullptr, nullptr);
    ICCompressEnd(encoder.handle);
    if (encoded != ICERR_OK || !format->biSizeImage || format->biSizeImage > maximum) return false;

    Codec decoder(fourcc, ICMODE_DECOMPRESS);
    if (!decoder.handle || ICDecompressBegin(decoder.handle, format, &input) != ICERR_OK) return false;
    const auto result = ICDecompress(decoder.handle, 0, format, compressed.data(), &input, decoded.data());
    ICDecompressEnd(decoder.handle);
    return result == ICERR_OK && original == decoded;
}

inline int verify(int argc, wchar_t **argv)
{
    if (argc < 5 || argc > 68) return 1;
    wchar_t system[MAX_PATH]{};
    if (!GetSystemDirectoryW(system, MAX_PATH)) return 1;
    const std::wstring filename(argv[2]);
    if (filename.empty() || filename.find_first_of(L"/\\:") != std::wstring::npos) return 1;
    const auto absolute = std::wstring(system) + L"\\" + filename;
    bool testedFrame = false;
    for (int i = 4; i < argc; ++i) {
        const std::wstring code(argv[i]);
        if (code.size() != 4) return 1;
        const DWORD handler = mmioFOURCC(code[0], code[1], code[2], code[3]);
        wchar_t registered[MAX_PATH]{};
        DWORD bytes = sizeof(registered);
        if (RegGetValueW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\Drivers32",
                         (L"vidc." + code).c_str(), RRF_RT_REG_SZ, nullptr, registered, &bytes) != ERROR_SUCCESS)
            return 1;
        if (_wcsicmp(registered, absolute.c_str()) && _wcsicmp(registered, filename.c_str())) return 1;
        Codec codec(handler, ICMODE_COMPRESS);
        ICINFO info{};
        info.dwSize = sizeof(info);
        if (!codec.handle || ICGetInfo(codec.handle, &info, sizeof(info)) < (LRESULT)sizeof(info)
                || info.fccType != ICTYPE_VIDEO || info.fccHandler != handler) return 1;
        if (code == argv[3]) {
            if (!losslessFrame(handler)) return 1;
            testedFrame = true;
        }
    }
    return testedFrame ? 0 : 1;
}

} // namespace VfwProbe
