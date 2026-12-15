#pragma once
#include <windows.h>
#include <propsys.h>
#include <shlwapi.h>
#include <shobjidl.h>
#include <thumbcache.h>
#include <wrl/client.h>
#include <cstdlib>
#include <cwchar>
#include <string>
#include <vector>

namespace ShellProbe {
using Microsoft::WRL::ComPtr;

inline std::wstring defaultValue(HKEY root,const std::wstring &key)
{
    wchar_t value[1024]{};
    DWORD size=sizeof(value);
    return RegGetValueW(root,key.c_str(),nullptr,RRF_RT_REG_SZ,nullptr,value,&size)==ERROR_SUCCESS
        ?std::wstring(value):std::wstring{};
}

inline bool thumbnailAssociation(const std::wstring &extension,const wchar_t *clsid,const wchar_t *interfaceId)
{
    const auto progId=defaultValue(HKEY_CLASSES_ROOT,extension);
    const auto handler=std::wstring(L"\\shellex\\")+interfaceId;
    for (const auto &base : {extension,progId,L"SystemFileAssociations\\"+extension}) {
        if (base.empty()) continue;
        const auto association=defaultValue(HKEY_CLASSES_ROOT,base+handler);
        if (!association.empty()) return _wcsicmp(association.c_str(),clsid)==0;
    }
    return false;
}

template<typename Interface>
bool loadHandler(const wchar_t *clsid,const wchar_t *dll,ComPtr<Interface> &handler)
{
    const auto key=std::wstring(L"CLSID\\")+clsid+L"\\InProcServer32";
    if (_wcsicmp(defaultValue(HKEY_CLASSES_ROOT,key).c_str(),dll)) return false;
    CLSID id{};
    if (FAILED(CLSIDFromString(clsid,&id)) || FAILED(CoCreateInstance(id,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(handler.GetAddressOf()))))
        return false;
    wchar_t loaded[1024]{};
    const auto module=GetModuleHandleW(dll);
    return module && GetModuleFileNameW(module,loaded,1024) && !_wcsicmp(loaded,dll);
}

template<typename Interface>
bool activate(const wchar_t *clsid,const wchar_t *dll,const wchar_t *document,ComPtr<Interface> &handler)
{
    if (!loadHandler(clsid,dll,handler)) return false;
    ComPtr<IInitializeWithStream> initialize;
    ComPtr<IStream> stream;
    return SUCCEEDED(handler.As(&initialize))
        && SUCCEEDED(SHCreateStreamOnFileEx(document,STGM_READ|STGM_SHARE_DENY_WRITE,0,FALSE,nullptr,stream.GetAddressOf()))
        && SUCCEEDED(initialize->Initialize(stream.Get(),STGM_READ));
}

inline bool fixtureBitmap(HBITMAP image,DWORD left=0xc92a25,DWORD right=0x21af47,int tolerance=0)
{
    BITMAP bitmap{};
    if (!GetObjectW(image,sizeof(bitmap),&bitmap) || bitmap.bmWidth!=32 || bitmap.bmHeight!=16) return false;
    BITMAPINFO info{};
    info.bmiHeader.biSize=sizeof(BITMAPINFOHEADER);
    info.bmiHeader.biWidth=32;
    info.bmiHeader.biHeight=-16;
    info.bmiHeader.biPlanes=1;
    info.bmiHeader.biBitCount=32;
    DWORD pixels[32*16]{};
    const auto dc=CreateCompatibleDC(nullptr);
    if (!dc) return false;
    const auto lines=GetDIBits(dc,image,0,16,pixels,&info,DIB_RGB_COLORS);
    DeleteDC(dc);
    const auto matches=[tolerance](DWORD pixel,DWORD expected) {
        for (unsigned shift : {0u,8u,16u})
            if (std::abs(int((pixel>>shift)&0xff)-int((expected>>shift)&0xff))>tolerance) return false;
        return true;
    };
    return lines==16 && matches(pixels[8*32+8],left) && matches(pixels[8*32+24],right);
}

inline bool dimension(IPropertyStore *store,DWORD key,DWORD expected)
{
    const PROPERTYKEY property={{0x6444048f,0x4c8b,0x11d1,{0x8b,0x70,0x08,0x00,0x36,0xb1,0x1a,0x03}},key};
    PROPVARIANT value{};
    const auto status=store->GetValue(property,&value);
    const bool valid=SUCCEEDED(status) && value.vt==VT_UI4 && value.ulVal==expected;
    PropVariantClear(&value);
    return valid;
}

inline int verify(const wchar_t *document,const wchar_t *dll,const wchar_t *thumbId,const wchar_t *propertyId)
{
    const std::wstring extension=PathFindExtensionW(document);
    const auto propertyKey=L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\PropertySystem\\PropertyHandlers\\"+extension;
    if (!thumbnailAssociation(extension,thumbId,L"{e357fccd-a995-4576-b01f-234630154e96}")
            || _wcsicmp(defaultValue(HKEY_LOCAL_MACHINE,propertyKey).c_str(),propertyId))
        return 2;
    if (FAILED(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED))) return 3;
    int status=4;
    {
        ComPtr<IThumbnailProvider> thumbnail;
        ComPtr<IPropertyStore> properties;
        HBITMAP image=nullptr;
        WTS_ALPHATYPE alpha{};
        if (activate(thumbId,dll,document,thumbnail) && SUCCEEDED(thumbnail->GetThumbnail(64,&image,&alpha))
                && image && fixtureBitmap(image) && activate(propertyId,dll,document,properties)
                && dimension(properties.Get(),3,32) && dimension(properties.Get(),4,16)) status=0;
        if (image) DeleteObject(image);
    }
    CoUninitialize();
    return status;
}

inline int verifyLegacy(const wchar_t *document,const wchar_t *dll,const wchar_t *thumbId)
{
    if (!thumbnailAssociation(PathFindExtensionW(document),thumbId,L"{bb2e617c-0920-11d1-9a0b-00c04fc2d6c1}")) return 2;
    if (FAILED(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED))) return 3;
    int status=4;
    {
        ComPtr<IExtractImage> thumbnail;
        ComPtr<IPersistFile> file;
        SIZE size{128,128};
        DWORD priority=0, flags=IEIFLAG_QUALITY;
        wchar_t location[2048]{};
        HBITMAP image=nullptr;
        if (loadHandler(thumbId,dll,thumbnail) && SUCCEEDED(thumbnail.As(&file))
                && SUCCEEDED(file->Load(document,STGM_READ))
                && SUCCEEDED(thumbnail->GetLocation(location,2048,&priority,&size,32,&flags))
                && SUCCEEDED(thumbnail->Extract(&image)) && image
                && fixtureBitmap(image,0xd72825,0x21af47,3)) status=0;
        if (image) DeleteObject(image);
    }
    CoUninitialize();
    return status;
}
}
