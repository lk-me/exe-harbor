#pragma once
#include <windows.h>
#include <vulkan/vulkan_core.h>
#include <cstdio>
#include <cwchar>
#include <string>

namespace VulkanProbe {

// Each process sees the system directory for its own bitness. The Qt caller
// checks the installed module digest and selects native only for this process.
inline int verify()
{
    wchar_t system[MAX_PATH]{};
    const auto size=GetSystemDirectoryW(system,MAX_PATH);
    if (!size || size>=MAX_PATH) return 1;
    const std::wstring path=std::wstring(system)+L"\\vulkan-1.dll";
    const auto module=LoadLibraryW(path.c_str());
    wchar_t actual[MAX_PATH]{};
    if (!module || !GetModuleFileNameW(module,actual,MAX_PATH) || _wcsicmp(actual,path.c_str())) return 2;
    const auto entry=reinterpret_cast<PFN_vkGetInstanceProcAddr>(GetProcAddress(module,"vkGetInstanceProcAddr"));
    if (!entry) return 3;
    const auto enumerateVersion=reinterpret_cast<PFN_vkEnumerateInstanceVersion>(entry(nullptr,"vkEnumerateInstanceVersion"));
    const auto create=reinterpret_cast<PFN_vkCreateInstance>(entry(nullptr,"vkCreateInstance"));
    uint32_t version=0;
    if (!enumerateVersion || enumerateVersion(&version)!=VK_SUCCESS || !create) return 4;
    VkApplicationInfo app{};
    app.sType=VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app.pApplicationName="ExeHarbor";
    app.apiVersion=VK_API_VERSION_1_0;
    VkInstanceCreateInfo info{};
    info.sType=VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    info.pApplicationInfo=&app;
    VkInstance instance{};
    if (create(&info,nullptr,&instance)!=VK_SUCCESS) return 5;
    const auto devices=reinterpret_cast<PFN_vkEnumeratePhysicalDevices>(entry(instance,"vkEnumeratePhysicalDevices"));
    const auto destroy=reinterpret_cast<PFN_vkDestroyInstance>(entry(instance,"vkDestroyInstance"));
    uint32_t count=0;
    const bool ready=devices && devices(instance,&count,nullptr)==VK_SUCCESS && count>0;
    if (destroy) destroy(instance,nullptr);
    if (!ready || !destroy) return 6;
    std::printf("%u.%u.%u\n",VK_API_VERSION_MAJOR(version),VK_API_VERSION_MINOR(version),VK_API_VERSION_PATCH(version));
    return 0;
}
}
