// Textbook regression only. Matches indicate resemblance, not a malware verdict.
import "pe"
import "math"

private rule Exercise_Image {
    condition:
        uint16(0) == 0x5a4d and pe.is_pe and pe.number_of_signatures == 0
}

rule Exercise_RegistryDriver {
    strings:
        $s0 = "RtlWriteRegistryValue" ascii
        $s1 = "RtlCreateRegistryKey" ascii
        $s2 = "KeTickCount" ascii
    condition:
        Exercise_Image and all of them
}

rule Exercise_DeviceDriver {
    strings:
        $s0 = "IoCreateSymbolicLink" ascii
        $s1 = "IoDeleteSymbolicLink" ascii
        $s2 = "IoGetCurrentProcess" ascii
    condition:
        Exercise_Image and all of them
}

rule Exercise_ThreadDialog {
    strings:
        $s0 = "CreateThread" ascii
        $s1 = "MessageBoxA" ascii
        $s2 = "reboot" ascii
    condition:
        Exercise_Image and all of them
}

rule Exercise_ResourceWeb {
    strings:
        $s0 = "FindResourceA" ascii
        $s1 = "LoadResource" ascii
        $s2 = "InternetOpenUrlA" ascii
        $s3 = "InternetReadFile" ascii
        $s4 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ" ascii
    condition:
        Exercise_Image and all of them
}

rule Exercise_DesktopCapture {
    strings:
        $s0 = "CreateCompatibleBitmap" ascii
        $s1 = "CreateCompatibleDC" ascii
        $s2 = "GetDesktopWindow" ascii
        $s3 = "WriteFile" ascii
    condition:
        Exercise_Image and all of them
}

rule Exercise_CacheProcess {
    strings:
        $s0 = "URLDownloadToCacheFileA" ascii
        $s1 = "CreateProcessA" ascii
        $s2 = "GetUserNameA" ascii
    condition:
        Exercise_Image and all of them
}

rule Exercise_CacheRead {
    strings:
        $s0 = "URLDownloadToCacheFileA" ascii
        $s1 = "CreateProcessA" ascii
        $s2 = "InternetReadFile" ascii
    condition:
        Exercise_Image and all of them
}

rule Exercise_BranchExercise {
    strings:
        $s0 = "Good Job" ascii
        $s1 = "disappoint" ascii
        $s2 = "printf" ascii
    condition:
        Exercise_Image and all of them
}

rule Exercise_NetworkExercise {
    strings:
        $s0 = "not enough name" ascii
        $s1 = "internet unable" ascii
        $s2 = "_strdup" ascii
    condition:
        Exercise_Image and all of them
}

rule Exercise_ProcessViewer {
    strings:
        $s0 = "GetPriorityClass" ascii
        $s1 = "CreateToolhelp32Snapshot" ascii
        $s2 = "Process Viewer" ascii
    condition:
        Exercise_Image and all of them
}

rule Exercise_DebugDialog {
    strings:
        $s0 = "OLLYDBG" ascii
        $s1 = "FindWindowA" ascii
        $s2 = "password" ascii
    condition:
        Exercise_Image and all of them
}

rule Exercise_Launcher {
    strings:
        $s0 = "fillPreambleBuffer" ascii
        $s1 = "doSetRegStart" ascii
        $s2 = "doSetRegEnd" ascii
    condition:
        Exercise_Image and all of them
}

rule Exercise_Downloader {
    strings:
        $s0 = "URLDownloadToFileA" ascii
        $s1 = "GetModuleFileNameA" ascii
        $s2 = "VirtualAlloc" ascii
        $s3 = "MessageBoxA" ascii
    condition:
        Exercise_Image and all of them
}

rule Exercise_FTP {
    strings:
        $s0 = "FtpPutFileA" ascii
        $s1 = "InternetConnectA" ascii
        $s2 = "FindFirstFileA" ascii
    condition:
        Exercise_Image and all of them
}

rule Exercise_Client {
    strings:
        $s0 = "AUHttpResponseError" ascii
        $s1 = "AUNotConnectedError" ascii
        $s2 = "GetSystemDefaultLCID" ascii
    condition:
        Exercise_Image and all of them
}

rule Exercise_Connectivity {
    strings:
        $s0 = "InternetGetConnectedState" ascii
        $s1 = "Success" ascii
        $s2 = "Connection" ascii
    condition:
        Exercise_Image and all of them
}

rule Exercise_Automation {
    strings:
        $s0 = "OleInitialize" ascii
        $s1 = "OleUninitialize" ascii
        $s2 = "CoCreateInstance" ascii
        $s3 = "__getmainargs" ascii
    condition:
        Exercise_Image and all of them
}

rule Exercise_LibraryExercise {
    strings:
        $s0 = "mystery" ascii
        $s1 = "TlsGetValue" ascii
        $s2 = "TlsSetValue" ascii
    condition:
        Exercise_Image and all of them
}

rule Exercise_Scheduler {
    strings:
        $s0 = "NetScheduleJobAdd" ascii
        $s1 = "GetEnvironmentVariableA" ascii
        $s2 = "GetVersionExA" ascii
    condition:
        Exercise_Image and all of them
}

rule Exercise_DenseLoader {
    strings:
        $loader = "LoadLibraryA"
        $resolver = "GetProcAddress"
    condition:
        Exercise_Image and all of them and pe.machine == pe.MACHINE_I386 and
        pe.number_of_imports <= 10 and math.entropy(0, filesize) > 7.1
}

rule Exercise_EncodedBlob {
    condition:
        filesize >= 512 and filesize <= 16384 and math.count(0) == 0 and
        math.count(0xe2) > 0 and math.entropy(0, filesize) < 4.5 and
        (for all i in (64..255) : (uint8(i) >= 65 and uint8(i) <= 80))
}

rule Exercise_RawCode {
    condition:
        filesize >= 512 and filesize <= 16384 and uint16(0) != 0x5a4d and
        math.count(0xe8) >= 8 and math.count(0x31) >= 10 and math.count(0x75) >= 12 and
        math.percentage(255) > 0.09 and math.percentage(0) > 0.05 and
        math.entropy(0, filesize) > 5.5 and math.entropy(0, filesize) < 6.8
}
