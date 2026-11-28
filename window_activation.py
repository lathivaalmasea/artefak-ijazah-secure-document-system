"""Normal Win32 foreground request; respects OS policy, no input/focus hacks."""
import os

def request_foreground(handle):
    if os.name != 'nt': return {'native': False, 'accepted': False, 'foreground': False}
    import ctypes
    from ctypes import wintypes
    try:
        user32=ctypes.WinDLL('user32',use_last_error=True)
        user32.SetForegroundWindow.argtypes=[wintypes.HWND]
        user32.SetForegroundWindow.restype=wintypes.BOOL
        user32.GetForegroundWindow.argtypes=[]
        user32.GetForegroundWindow.restype=wintypes.HWND
        accepted=bool(user32.SetForegroundWindow(handle))
        return {'native':True,'accepted':accepted,'foreground':user32.GetForegroundWindow()==handle}
    except (OSError,ValueError,TypeError):
        return {'native':False,'accepted':False,'foreground':False}

def foreground_matches(handle):
    if os.name != 'nt': return None
    import ctypes
    from ctypes import wintypes
    try:
        user32=ctypes.WinDLL('user32',use_last_error=True)
        user32.GetForegroundWindow.argtypes=[]
        user32.GetForegroundWindow.restype=wintypes.HWND
        return user32.GetForegroundWindow()==handle
    except (OSError,ValueError,TypeError):
        return None
