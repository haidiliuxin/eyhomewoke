"""Local, read-only Windows Event Log subscription. No service installation."""
import ctypes as ct
from ctypes import wintypes as w
import os
from contextlib import ExitStack

CHANNEL = "Microsoft-Windows-Sysmon/Operational"


def _api(lib, name, result, *args):
    fn = getattr(lib, name)
    fn.restype = result
    fn.argtypes = args
    return fn


class Subscription:
    def __init__(self):
        if os.name != "nt":
            raise RuntimeError("实时订阅仅支持 Windows")
        k = ct.WinDLL("kernel32", use_last_error=True)
        e = ct.WinDLL("wevtapi", use_last_error=True)
        h, d, ptr = w.HANDLE, w.DWORD, ct.c_void_p
        create = _api(k, "CreateEventW", h, ptr, w.BOOL, w.BOOL, w.LPCWSTR)
        close = _api(k, "CloseHandle", w.BOOL, h)
        self.wait = _api(k, "WaitForSingleObject", d, h, d)
        subscribe = _api(e, "EvtSubscribe", h, h, h, w.LPCWSTR, w.LPCWSTR, h, ptr, ptr, d)
        self.release = _api(e, "EvtClose", w.BOOL, h)
        self.next = _api(e, "EvtNext", w.BOOL, h, d, ct.POINTER(h), d, d, ct.POINTER(d))
        self.render = _api(e, "EvtRender", w.BOOL, h, h, d, d, ptr, ct.POINTER(d), ct.POINTER(d))
        with ExitStack() as stack:
            self.signal = create(None, False, False, None)
            if not self.signal:
                raise ct.WinError(ct.get_last_error())
            stack.callback(close, self.signal)
            # EvtSubscribeToFutureEvents | EvtSubscribeStrict
            self.handle = subscribe(None, self.signal, CHANNEL, "*", None, None, None, 0x10001)
            if not self.handle:
                raise ct.WinError(ct.get_last_error())
            stack.callback(self.release, self.handle)
            self.stack = stack.pop_all()
        self.pending = True

    def close(self):
        self.stack.close()

    def xml(self, event):
        size, count = w.DWORD(), w.DWORD()
        self.render(None, event, 1, 0, None, ct.byref(size), ct.byref(count))
        if ct.get_last_error() != 122:
            raise ct.WinError(ct.get_last_error())
        buf = ct.create_unicode_buffer(size.value // ct.sizeof(ct.c_wchar) + 1)
        if not self.render(None, event, 1, ct.sizeof(buf), buf, ct.byref(size), ct.byref(count)):
            raise ct.WinError(ct.get_last_error())
        return buf.value

    def read(self):
        if not self.pending:
            state = self.wait(self.signal, 300)
            if state == 258:
                return []
            if state != 0:
                raise ct.WinError(ct.get_last_error())
        handles, count = (w.HANDLE * 64)(), w.DWORD()
        if not self.next(self.handle, len(handles), handles, 0, 0, ct.byref(count)):
            code = ct.get_last_error()
            if code in (259, 1460):
                self.pending = False
                return []
            raise ct.WinError(code)
        self.pending = True
        try:
            return [self.xml(handle) for handle in handles[:count.value]]
        finally:
            for handle in handles[:count.value]:
                self.release(handle)
