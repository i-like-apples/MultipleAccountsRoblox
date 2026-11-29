// Paste the executable filename, including .exe, between the parentheses below.
constexpr wchar_t kExeName[] = LR"(RobloxPlayerBeta.exe)";

// Paste the full or short Event name between these parentheses. Keep backslashes as written.
constexpr wchar_t kEventName[] = LR"(\Sessions\1\BaseNamedObjects\ROBLOX_singletonEvent)";

// Build in a Visual Studio developer prompt:
// cl /nologo /std:c++17 /EHsc /O2 /MT Find-NamedEventHandle.cpp
// Usage: Find-NamedEventHandle.exe [exeName eventName] [--once]
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0603
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <processsnapshot.h>
#include <tlhelp32.h>

#include <cinttypes>
#include <cstdio>
#include <map>
#include <memory>
#include <set>
#include <string_view>
#include <utility>
#include <vector>

namespace {
using Text = std::wstring_view;

bool sameName(Text left, Text right) {
    return CompareStringOrdinal(left.data(), static_cast<int>(left.size()),
                                right.data(), static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
}

bool CloseRemoteHandle(DWORD pid, HANDLE remoteHandle) {
    // Open the target process with permission to duplicate handles
    HANDLE hProcess = OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid);
    if (hProcess == NULL) {
//        std::fw << "OpenProcess failed. Error: " << GetLastError() << std::endl;
        return false;
    }

    HANDLE hLocalDuplicate = NULL;

    // Duplicate the handle with DUPLICATE_CLOSE_SOURCE to close it in the remote process
    BOOL success = DuplicateHandle(
        hProcess,                   // Source process handle
        remoteHandle,               // Handle value (hex) in the target process
        GetCurrentProcess(),        // Target process (our process)
        &hLocalDuplicate,           // Receives our duplicate handle
        0,                          // Desired access (ignored due to DUPLICATE_SAME_ACCESS)
        FALSE,                      // Not inheritable
        DUPLICATE_CLOSE_SOURCE | DUPLICATE_SAME_ACCESS
    );

    if (!success) {
//        std::cerr << "DuplicateHandle failed. Error: " << GetLastError() << std::endl;
        CloseHandle(hProcess);
        return false;
    }

    // Close the duplicated handle in our own process so it doesn't leak
    if (hLocalDuplicate != NULL) {
        CloseHandle(hLocalDuplicate);
    }

    CloseHandle(hProcess);
    return true;
}

Text leaf(Text name) {
    const auto separator = name.find_last_of(L'\\');
    return separator == Text::npos ? name : name.substr(separator + 1);
}

struct CloseWinHandle {
    void operator()(HANDLE h) const { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
};
using WinHandle = std::unique_ptr<void, CloseWinHandle>;

DWORD findProcesses(Text exe, std::vector<DWORD>& ids) {
    WinHandle list(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (list.get() == INVALID_HANDLE_VALUE) return GetLastError();
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    BOOL available = Process32FirstW(list.get(), &entry);
    while (available) {
        if (sameName(entry.szExeFile, exe)) ids.push_back(entry.th32ProcessID);
        available = Process32NextW(list.get(), &entry);
    }
    const DWORD error = GetLastError();
    return error == ERROR_NO_MORE_FILES ? ERROR_SUCCESS : error;
}

struct Snapshot {
    HPSS data{};
    HPSSWALK marker{};
    ~Snapshot() {
        if (marker) PssWalkMarkerFree(marker);
        if (data) PssFreeSnapshot(GetCurrentProcess(), data);
    }
};

DWORD readEvents(DWORD pid, Text exe, Text wanted, std::set<std::uintptr_t>& handles) {
    WinHandle process(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_DUP_HANDLE, FALSE, pid));
    if (!process) return GetLastError();

    // Recheck the image on the opened process in case the PID was recycled.
    wchar_t path[32768];
    DWORD length = static_cast<DWORD>(sizeof(path) / sizeof(path[0]));
    if (!QueryFullProcessImageNameW(process.get(), 0, path, &length)) return GetLastError();
    if (!sameName(leaf(Text(path, length)), exe)) return ERROR_NOT_FOUND;

    Snapshot snapshot;
    auto flags = PSS_CAPTURE_HANDLES | PSS_CAPTURE_HANDLE_NAME_INFORMATION |
                 PSS_CAPTURE_HANDLE_TYPE_SPECIFIC_INFORMATION;
    DWORD error = PssCaptureSnapshot(process.get(), flags, 0, &snapshot.data);
    if (error != ERROR_SUCCESS) return error;
    error = PssWalkMarkerCreate(nullptr, &snapshot.marker);
    if (error != ERROR_SUCCESS) return error;

    const bool useLeaf = wanted.find(L'\\') == Text::npos;
    PSS_HANDLE_ENTRY entry{};
    while ((error = PssWalkSnapshot(snapshot.data, PSS_WALK_HANDLES, snapshot.marker,
                                    &entry, sizeof(entry))) == ERROR_SUCCESS) {
        if (!(entry.Flags & PSS_HANDLE_HAVE_TYPE) || entry.ObjectType != PSS_OBJECT_TYPE_EVENT ||
            !(entry.Flags & PSS_HANDLE_HAVE_NAME) || !entry.ObjectName) continue;
        Text name(entry.ObjectName, entry.ObjectNameLength / sizeof(wchar_t));
        while (!name.empty() && name.back() == L'\0') name.remove_suffix(1);
        if (!name.empty() && sameName(useLeaf ? leaf(name) : name, wanted))
            handles.insert(reinterpret_cast<std::uintptr_t>(entry.Handle));
    }
    return error == ERROR_NO_MORE_ITEMS ? ERROR_SUCCESS : error;
}

void reportError(DWORD error, DWORD pid) {
    wchar_t message[512]{};
    FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr,
                   error, 0, message, 512, nullptr);
    if (pid) std::fwprintf(stderr, L"PID %lu: ", pid);
    std::fwprintf(stderr, L"Windows error %lu. %ls\n", error, message);
}

int run(Text exe, Text name, bool once) {
    std::map<DWORD, DWORD> previousErrors;
    if (!once) std::fwprintf(stderr, L"Watching %.*ls for %.*ls. Press Ctrl+C to stop.\n",
        static_cast<int>(exe.size()), exe.data(), static_cast<int>(name.size()), name.data());
    for (;;) {
        std::vector<DWORD> ids;
        const DWORD error = findProcesses(exe, ids);
        if (error) { reportError(error, 0); return 2; }

        std::map<DWORD, DWORD> currentErrors;
        bool found = false;
        bool inspected = false;
        for (DWORD pid : ids) {
            std::set<std::uintptr_t> handles;
            const DWORD status = readEvents(pid, exe, name, handles);
            if (status) {
                const auto last = previousErrors.find(pid);
                if (last == previousErrors.end() || last->second != status) reportError(status, pid);
                currentErrors.emplace(pid, status);
                continue;
            }
            inspected = true;
            for (auto handle : handles) {
                found = true;
                std::printf("%lu\t0x%" PRIXPTR "\n", pid, handle);
                if (CloseRemoteHandle(pid, (HANDLE)handle)) {
                    std::fwprintf(stderr, L"Handle closed successfully.\n");
                }
                std::fflush(stdout);
            }
        }
        if (once) {
            if (found) return 0;
            if (!ids.empty() && !inspected) return 2;
            std::fwprintf(stderr, L"No matching open Event handle found.\n");
            return 1;
        }
        previousErrors = std::move(currentErrors);
        Sleep(250);
    }
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    const bool once = (argc == 2 || argc == 4) && Text(argv[argc - 1]) == L"--once";
    const int nameCount = argc - 1 - static_cast<int>(once);
    Text exe = kExeName, name = kEventName;
    if (nameCount == 2) {
        exe = argv[1];
        name = argv[2];
    } else if (nameCount != 0) {
        std::fwprintf(stderr, L"Usage: Find-NamedEventHandle.exe [exeName eventName] [--once]\n");
        return 2;
    }
    if (exe.size() <= 4 || exe.find_first_of(L"\\/") != Text::npos ||
        !sameName(exe.substr(exe.size() - 4), L".exe") || name.empty()) {
        std::fwprintf(stderr, L"Supply an executable filename ending in .exe and a nonempty Event name.\n");
        return 2;
    }
    return run(exe, name, once);
}
