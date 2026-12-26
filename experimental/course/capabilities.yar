import "pe"

// Capability combinations, not proof of execution. No sample identifiers.
private rule Course_PE {
    condition:
        uint16(0) == 0x5a4d and pe.is_pe
}

rule Course_RemoteMemoryThread {
    strings:
        $access = "OpenProcess" ascii fullword
        $alloc = "VirtualAllocEx" ascii fullword
        $write = "WriteProcessMemory" ascii fullword
        $thread = "CreateRemoteThread" ascii fullword
        $priv = "SeDebugPrivilege" ascii wide
        $token = "AdjustTokenPrivileges" ascii fullword
    condition:
        Course_PE and $access and $thread and (($alloc and $write) or ($priv and $token)) and
        (pe.number_of_signatures == 0 or ($priv and $token))
}

rule Course_SuspendedImageReplacement {
    strings:
        $launch = "CreateProcess" ascii
        $map = "NtUnmapViewOfSection" ascii
        $unmap = "ZwUnmapViewOfSection" ascii
        $ctx = "SetThreadContext" ascii
        $resume = "ResumeThread" ascii
        $write = "WriteProcessMemory" ascii
    condition:
        Course_PE and $launch and ($map or $unmap) and $ctx and $resume and $write
}

rule Course_ServiceCommandChannel {
    strings:
        $service = "CreateService" ascii
        $shell = "cmd.exe" ascii wide nocase
        $launch1 = "CreateProcess" ascii
        $launch2 = "ShellExecute" ascii
        $net1 = "InternetOpen" ascii
        $net2 = "WSAStartup" ascii
        $net3 = "connect" ascii fullword
        $net4 = "http://" ascii wide
        $reg = "RegSetValue" ascii
        $persist = "netsvcs" ascii wide nocase
    condition:
        Course_PE and $service and $shell and any of ($launch*) and
        any of ($net*) and ($reg or $persist or ($net1 and $launch2)) and pe.number_of_signatures == 0
}

rule Course_NetworkAutorunCopy {
    strings:
        $key = "CurrentVersion\\Run" ascii wide nocase
        $set = "RegSetValue" ascii
        $copy = "CopyFile" ascii
        $self = "GetModuleFileName" ascii
        $read = "InternetReadFile" ascii
        $open = "InternetOpenUrl" ascii
        $url = "http://" ascii wide
    condition:
        Course_PE and all of them and pe.number_of_signatures == 0
}

rule Course_NetworkCommandPipe {
    strings:
        $pipe1 = "CreatePipe" ascii
        $pipe2 = "PeekNamedPipe" ascii
        $exec = "CreateProcess" ascii
        $sh = "cmd.exe" ascii wide nocase
        $net1 = "WSAStartup" ascii
        $net2 = "InternetReadFile" ascii
        $net3 = "InternetOpen" ascii
        $net4 = "connect" ascii fullword
        $net5 = "WS2_32" ascii nocase
        $net6 = "WSASocket" ascii
    condition:
        Course_PE and $sh and $exec and $pipe1 and ($pipe2 or 2 of ($net*)) and any of ($net*)
}

rule Course_DownloadAndLaunch {
    strings:
        $download = "URLDownloadToFile" ascii
        $net1 = "http://" ascii wide
        $net2 = "https://" ascii wide
        $run1 = "WinExec" ascii
        $run2 = "CreateProcess" ascii
        $run3 = "ShellExecute" ascii
        $cache = "DeleteUrlCacheEntry" ascii
        $priv = "SeDebugPrivilege" ascii wide
        $temp = "GetTempPath" ascii
        $delay = "Sleep" ascii fullword
    condition:
        Course_PE and $download and any of ($net*) and any of ($run*) and
        ($cache or $priv or ($delay and $temp)) and pe.number_of_signatures == 0
}

rule Course_KeyboardCaptureContext {
    strings:
        $focus = "GetForegroundWindow" ascii fullword
        $title = "GetWindowText" ascii
        $log = "WriteFile" ascii fullword
        $hook = "SetWindowsHookEx" ascii
        $next = "CallNextHookEx" ascii
    condition:
        Course_PE and all of them and pe.number_of_signatures == 0
}

rule Course_PDF_AutomaticScript {
    strings:
        $trigger1 = "/OpenAction" ascii fullword
        $trigger2 = "/AA" ascii fullword
        $js = "/JavaScript" ascii fullword
        $body = "/JS" ascii fullword
        $risk1 = "unescape(" ascii
        $risk2 = "fromCharCode" ascii
        $risk3 = "/EmbeddedFile" ascii
        $risk4 = "/Launch" ascii
        $risk5 = "/FlateDecode" ascii
        $form = "/AcroForm" ascii
    condition:
        uint32be(0)==0x25504446 and any of ($trigger*) and $js and $body and
        (any of ($risk1,$risk2,$risk3,$risk4) or ($risk5 and not $form))
}

rule Course_ScriptRemoteExecution {
    strings:
        $shell1 = "WScript.Shell" ascii wide nocase
        $shell2 = "Shell.Application" ascii wide nocase
        $fetch1 = "XMLHTTP" ascii wide nocase
        $fetch2 = "WinHttpRequest" ascii wide nocase
        $stream = "ADODB.Stream" ascii wide nocase
        $write = "SaveToFile" ascii wide nocase
        $invoke1 = ".Run" ascii wide nocase
        $invoke2 = ".Exec" ascii wide nocase
        $invoke3 = ".ShellExecute" ascii wide nocase
    condition:
        uint16(0)!=0x5a4d and any of ($shell*) and any of ($fetch*) and
        $stream and $write and any of ($invoke*)
}


rule Course_DriverServiceStaging {
    strings:
        $ext = ".sys" ascii wide nocase
        $path = "system32" ascii wide nocase
        $create = "CreateService" ascii
        $start = "StartService" ascii
        $scm = "OpenSCManager" ascii
        $io = "DeviceIoControl" ascii
        $drop = "WriteFile" ascii fullword
        $image = "GetModuleFileName" ascii
    condition:
        Course_PE and $ext and $path and $create and $start and $scm and
        ($io or ($drop and $image)) and pe.number_of_signatures == 0
}

rule Course_SocketCommandInterpreter {
    strings:
        $shell = "cmd" ascii wide fullword nocase
        $spawn = "CreateProcess" ascii
        $net = "WSASocket" ascii
        $lib = "WS2_32" ascii nocase
        $wait = "Sleep" ascii fullword
        $init = "WSAStartup" ascii fullword
        $io = "CreatePipe" ascii fullword
    condition:
        Course_PE and $shell and $spawn and $net and $lib and
        ($io or $wait or $init) and pe.number_of_signatures == 0
}

rule Course_InternetServiceMutex {
    strings:
        $single = "CreateMutex" ascii
        $scm = "OpenSCManager" ascii
        $create = "CreateService" ascii
        $ctl = "StartServiceCtrlDispatcher" ascii
        $open = "InternetOpen" ascii
        $read = "InternetOpenUrl" ascii
        $sleep = "Sleep" ascii fullword
    condition:
        Course_PE and all of them and pe.number_of_signatures == 0
}

rule Course_PDF_ActivePayload {
    strings:
        $auto = "/OpenAction" fullword
        $action = "/Launch" fullword
        $file = "/EmbeddedFile" fullword
        $script = "/JavaScript" fullword
        $cmd1 = "powershell" nocase
        $cmd2 = "cmd.exe" nocase
        $cmd3 = "wscript" nocase
    condition:
        uint32be(0)==0x25504446 and ($auto or $script) and ($action or $file) and any of ($cmd*)
}

rule Course_ScriptDecodeAndInvoke {
    strings:
        $ps1 = "FromBase64String" ascii wide nocase
        $ps2 = "EncodedCommand" ascii wide nocase
        $net1 = "DownloadString" ascii wide nocase
        $net2 = "DownloadData" ascii wide nocase
        $net3 = "WebClient" ascii wide nocase
        $invoke1 = "Invoke-Expression" ascii wide nocase
        $invoke2 = "IEX" fullword ascii wide nocase
        $invoke3 = "Reflection.Assembly" ascii wide nocase
    condition:
        uint16(0)!=0x5a4d and any of ($ps*) and any of ($net*) and any of ($invoke*)
}
