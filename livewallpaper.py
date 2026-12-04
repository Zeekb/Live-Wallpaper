"""
Live wallpaper for Windows - same video on every monitor, with a system tray.

Tray menu:  Change video >  Browse or drop a file...
                            (recently used videos)
                            Clear recent list
            Quit

Install once:
  pip install pystray pillow tkinterdnd2

Usage:
  python livewallpaper.py                  (loads the last video you used)
  python live_wallpaper_v4.py "C:\\path\\to\\video.mp4"

Tip: run with `pythonw` instead of `python` to hide the console window.
Quit from the tray icon (right-click > Quit).
"""

import ctypes
import json
import math
import os
import queue
import subprocess
import sys
import time
import tkinter as tk
from ctypes import wintypes
from tkinter import filedialog, messagebox

import pystray
from PIL import Image, ImageDraw, ImageTk

try:
    from tkinterdnd2 import DND_FILES, TkinterDnD
    HAVE_DND = True
except ImportError:
    HAVE_DND = False

# ---- Settings ---------------------------------------------------------------
MPV_PATH = r"C:\Users\Zeek\Desktop\Software\mpv-x86_64-20261203-git-6a98198312\mpv.exe"


def resource_path(name):
    """Find a bundled file, both as a plain script and as a PyInstaller exe."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, name)


# Settings live in a permanent folder, not next to the (temporary) exe
APP_DIR = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "LiveWallpaper")
os.makedirs(APP_DIR, exist_ok=True)

CONFIG_PATH = os.path.join(APP_DIR, "wallpaper_config.json")
ICON_PATH = resource_path("wallpaper_icon.ico")
MAX_RECENT = 8   # how many recent videos to remember
VIDEO_TYPES = [
    ("Video files", "*.mp4 *.mkv *.webm *.avi *.mov *.gif"),
    ("All files", "*.*"),
]

# ---- DPI awareness (must happen before any window calls) --------------------
try:
    ctypes.windll.shcore.SetProcessDpiAwareness(2)  # per-monitor aware
except Exception:
    ctypes.windll.user32.SetProcessDPIAware()

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32

# ---- Win32 function signatures ----------------------------------------------
user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
user32.FindWindowW.restype = wintypes.HWND
user32.FindWindowExW.argtypes = [wintypes.HWND, wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR]
user32.FindWindowExW.restype = wintypes.HWND
user32.SendMessageTimeoutW.argtypes = [
    wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM,
    wintypes.UINT, wintypes.UINT, ctypes.POINTER(wintypes.DWORD),
]
user32.SendMessageTimeoutW.restype = wintypes.LPARAM
user32.SetParent.argtypes = [wintypes.HWND, wintypes.HWND]
user32.SetParent.restype = wintypes.HWND
user32.SetWindowPos.argtypes = [
    wintypes.HWND, wintypes.HWND, ctypes.c_int, ctypes.c_int,
    ctypes.c_int, ctypes.c_int, wintypes.UINT,
]
user32.SetWindowPos.restype = wintypes.BOOL
user32.ScreenToClient.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.POINT)]
user32.ScreenToClient.restype = wintypes.BOOL

EnumWindowsProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
user32.EnumWindows.argtypes = [EnumWindowsProc, wintypes.LPARAM]
user32.EnumWindows.restype = wintypes.BOOL

MonitorEnumProc = ctypes.WINFUNCTYPE(
    wintypes.BOOL, ctypes.c_void_p, ctypes.c_void_p,
    ctypes.POINTER(wintypes.RECT), wintypes.LPARAM,
)
user32.EnumDisplayMonitors.argtypes = [ctypes.c_void_p, ctypes.c_void_p, MonitorEnumProc, wintypes.LPARAM]
user32.EnumDisplayMonitors.restype = wintypes.BOOL

kernel32.CreateJobObjectW.restype = wintypes.HANDLE
kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
kernel32.SetInformationJobObject.argtypes = [
    wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
]


# ---- Job object: Windows kills mpv automatically when this script dies ------
class _BasicLimits(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _ExtendedLimits(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _BasicLimits),
        ("IoInfo", ctypes.c_ulonglong * 6),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


def create_kill_on_close_job():
    job = kernel32.CreateJobObjectW(None, None)
    info = _ExtendedLimits()
    info.BasicLimitInformation.LimitFlags = 0x2000  # KILL_ON_JOB_CLOSE
    kernel32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info))
    return job


def assign_to_job(job, proc):
    kernel32.AssignProcessToJobObject(job, int(proc._handle))


# ---- Finding the window behind the desktop icons ----------------------------
def get_wallpaper_window():
    progman = user32.FindWindowW("Progman", None)
    if not progman:
        return None

    result = wintypes.DWORD()
    user32.SendMessageTimeoutW(progman, 0x052C, 0, 0, 0x0, 1000, ctypes.byref(result))

    found = []

    def callback(hwnd, _lparam):
        if user32.FindWindowExW(hwnd, None, "SHELLDLL_DefView", None):
            worker = user32.FindWindowExW(None, hwnd, "WorkerW", None)
            if worker:
                found.append(worker)
        return True

    user32.EnumWindows(EnumWindowsProc(callback), 0)
    if found:
        return found[0]

    # Newer Windows 11 builds: WorkerW is a child of Progman
    return user32.FindWindowExW(progman, None, "WorkerW", None) or None


# ---- Monitors ---------------------------------------------------------------
def get_monitors():
    """Return a list of (x, y, width, height) in screen coordinates."""
    monitors = []

    def callback(_hmon, _hdc, rect, _lparam):
        r = rect.contents
        monitors.append((r.left, r.top, r.right - r.left, r.bottom - r.top))
        return True

    user32.EnumDisplayMonitors(None, None, MonitorEnumProc(callback), 0)
    return monitors


# ---- Window helpers ---------------------------------------------------------
def wait_for_window(title, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        hwnd = user32.FindWindowW(None, title)
        if hwnd:
            return hwnd
        time.sleep(0.1)
    return None


def place_window(child, parent, x, y, w, h):
    """Attach `child` to `parent` and cover the screen rectangle (x, y, w, h)."""
    user32.SetParent(child, parent)

    pt = wintypes.POINT(x, y)
    user32.ScreenToClient(parent, ctypes.byref(pt))

    SWP_NOZORDER = 0x0004
    SWP_NOACTIVATE = 0x0010
    SWP_SHOWWINDOW = 0x0040
    user32.SetWindowPos(
        child, None, pt.x, pt.y, w, h,
        SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW,
    )


# ---- The wallpaper itself ---------------------------------------------------
class Wallpaper:
    def __init__(self):
        self.job = create_kill_on_close_job()
        self.procs = []
        self.generation = 0

    def start(self, video):
        """(Re)start playback of `video` on every monitor."""
        self.stop()

        workerw = get_wallpaper_window()
        if not workerw:
            raise RuntimeError("Could not find the desktop wallpaper window.")

        monitors = get_monitors()
        if not monitors:
            raise RuntimeError("No monitors found.")

        self.generation += 1
        launched = []

        for i, (x, y, w, h) in enumerate(monitors):
            title = f"LiveWallpaper-{self.generation}-{i}"
            cmd = [
                MPV_PATH,
                f"--title={title}",
                "--force-window=immediate",
                "--no-border",
                f"--geometry={w}x{h}+{x}+{y}",
                "--loop-file=inf",
                "--no-audio",
                "--no-osc",
                "--no-input-default-bindings",
                "--panscan=1.0",
                "--hwdec=auto",
                video,
            ]
            proc = subprocess.Popen(cmd)
            assign_to_job(self.job, proc)
            self.procs.append(proc)
            launched.append((title, x, y, w, h))

        for title, x, y, w, h in launched:
            hwnd = wait_for_window(title)
            if hwnd:
                place_window(hwnd, workerw, x, y, w, h)
            else:
                print(f"Warning: window '{title}' did not appear.")

    def stop(self):
        for proc in self.procs:
            if proc.poll() is None:
                proc.terminate()
        for proc in self.procs:
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        self.procs = []


# ---- Saved settings and the recent-videos list ------------------------------
def load_config():
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_config(video, recent):
    try:
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump({"video": video, "recent": recent}, f, indent=2)
    except OSError:
        pass


def load_last_video():
    path = load_config().get("video")
    return path if isinstance(path, str) and os.path.isfile(path) else None


def load_recent():
    items = load_config().get("recent", [])
    if not isinstance(items, list):
        return []
    return [p for p in items if isinstance(p, str) and os.path.isfile(p)][:MAX_RECENT]


def same_path(a, b):
    return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))


def add_recent(recent, path):
    """Return a new list with `path` moved to the front (no duplicates)."""
    rest = [p for p in recent if not same_path(p, path)]
    return ([os.path.abspath(path)] + rest)[:MAX_RECENT]


def menu_label(path, max_len=45):
    """File name for a menu item: shortened, with '&' escaped for Windows menus."""
    name = os.path.basename(path)
    if len(name) > max_len:
        name = name[: max_len - 3] + "..."
    return name.replace("&", "&&")


# ---- Tray icon image --------------------------------------------------------
def make_icon_image():
    """Load wallpaper_icon.ico; if it's missing, draw a matching icon instead."""
    try:
        with Image.open(ICON_PATH) as ico:
            ico.size = max(ico.info.get("sizes", {ico.size}))   # largest embedded size
            return ico.convert("RGBA").copy()
    except Exception:
        pass

    size, scale = 64, 8                      # draw at 8x, then shrink for smooth edges
    S = size * scale
    u = S / 100.0                            # 1 unit on a 100x100 design grid
    purple, white = (107, 91, 214, 255), (255, 255, 255, 255)
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    def pts(points):
        return [(x * u, y * u) for x, y in points]

    def arc(cx, cy, r, a0, a1, n=8):
        return [(cx + r * math.cos(math.radians(a0 + (a1 - a0) * i / n)),
                 cy + r * math.sin(math.radians(a0 + (a1 - a0) * i / n)))
                for i in range(n + 1)]

    def stroke(points, width, closed=False):
        p = pts(points)
        if closed:
            p.append(p[0])
        for a, b in zip(p, p[1:]):
            d.line([a, b], fill=white, width=int(width * u))
        r = width * u / 2                    # round joints and ends
        for x, y in p:
            d.ellipse([x - r, y - r, x + r, y + r], fill=white)

    def solid(points, width):
        d.polygon(pts(points), fill=white)
        stroke(points, width, closed=True)

    d.rounded_rectangle([0, 0, S - 1, S - 1], radius=22 * u, fill=purple)

    for corner in (                          # corner brackets (the wallpaper frame)
        [(20, 36)] + arc(26, 26, 6, 180, 270) + [(36, 20)],
        [(64, 20)] + arc(74, 26, 6, 270, 360) + [(80, 36)],
        [(80, 64)] + arc(74, 74, 6, 0, 90) + [(64, 80)],
        [(36, 80)] + arc(26, 74, 6, 90, 180) + [(20, 64)],
    ):
        stroke(corner, 8)

    solid([(31, 71), (43, 51), (53, 63), (60, 54), (69, 71)], 4)   # mountains
    solid([(56, 26), (56, 46), (73, 36)], 4)                       # play triangle (the sun)

    return img.resize((size, size), Image.LANCZOS)


# ---- The app: Tk window (hidden) + tray icon --------------------------------
class App:
    def __init__(self, first_video):
        self.wallpaper = Wallpaper()
        self.commands = queue.Queue()   # tray thread -> Tk thread: (name, argument)
        self.change_window = None
        self.current_video = None
        self.recent = load_recent()

        # tkinterdnd2 needs its own root class to enable drag and drop
        self.root = TkinterDnD.Tk() if HAVE_DND else tk.Tk()
        self.root.withdraw()            # no main window, only tray + popup
        try:
            self.root.iconbitmap(default=ICON_PATH)   # icon for the popup window too
        except Exception:
            pass

        self.tray = pystray.Icon(
            "live_wallpaper", make_icon_image(), "Live Wallpaper", menu=self.build_menu()
        )

        if first_video:
            self.set_video(first_video)
        else:
            self.root.after(300, self.show_change_window)

    # -- Tray menu (built fresh each time it is shown) --
    def action(self, name, arg=None):
        """A menu callback that hands work to the Tk thread."""
        return lambda icon, item: self.commands.put((name, arg))

    def is_current(self, path):
        return lambda item: self.current_video is not None and same_path(self.current_video, path)

    def build_menu(self):
        return pystray.Menu(
            # Hidden item: runs when you double-click the tray icon
            pystray.MenuItem("Open", self.action("change"), default=True, visible=False),
            pystray.MenuItem("Change video", pystray.Menu(self.change_menu_items)),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Quit", self.action("quit")),
        )

    def change_menu_items(self):
        """Contents of the 'Change video' dropdown."""
        yield pystray.MenuItem("Browse or drop a file...", self.action("change"))
        yield pystray.Menu.SEPARATOR

        recent = [p for p in list(self.recent) if os.path.isfile(p)]
        if recent:
            for path in recent:
                yield pystray.MenuItem(
                    menu_label(path),
                    self.action("load", path),
                    checked=self.is_current(path),   # tick next to the playing video
                )
            yield pystray.Menu.SEPARATOR
            yield pystray.MenuItem("Clear recent list", self.action("clear_recent"))
        else:
            yield pystray.MenuItem("No recent videos", lambda icon, item: None, enabled=False)

    def refresh_menu(self):
        try:
            self.tray.update_menu()
        except Exception:
            pass

    # -- Changing the video --
    def set_video(self, path):
        path = os.path.abspath(path)
        if not os.path.isfile(path):
            messagebox.showerror("Live Wallpaper", f"File not found:\n{path}")
            self.recent = [p for p in self.recent if not same_path(p, path)]
            save_config(self.current_video, self.recent)
            self.refresh_menu()
            return False
        try:
            self.wallpaper.start(path)
        except Exception as exc:
            messagebox.showerror("Live Wallpaper", str(exc))
            return False

        self.current_video = path
        self.recent = add_recent(self.recent, path)
        save_config(path, self.recent)
        self.refresh_menu()
        return True

    def show_change_window(self):
        # Only one popup at a time
        if self.change_window is not None and self.change_window.winfo_exists():
            self.change_window.deiconify()
            self.change_window.lift()
            self.change_window.focus_force()
            return

        win = tk.Toplevel(self.root)
        win.title("Change live wallpaper")
        try:
            win.iconbitmap(ICON_PATH)   # set the icon on this window directly
        except Exception:
            pass
        win.geometry("420x220")
        win.resizable(False, False)
        win.attributes("-topmost", True)
        self.change_window = win
        self._popup_icon = ImageTk.PhotoImage(make_icon_image().resize((32, 32)))
        win.iconphoto(False, self._popup_icon)

        def choose(path):
            if self.set_video(path):
                win.destroy()

        def browse():
            path = filedialog.askopenfilename(
                parent=win, title="Choose a video", filetypes=VIDEO_TYPES
            )
            if path:
                choose(path)

        drop_text = (
            "Drag a video file here"
            if HAVE_DND
            else "Drag and drop unavailable\n(pip install tkinterdnd2)"
        )
        drop_zone = tk.Label(
            win, text=drop_text, relief="groove", borderwidth=2,
            font=("Segoe UI", 11), height=5,
        )
        drop_zone.pack(fill="both", expand=True, padx=16, pady=(16, 8))

        if HAVE_DND:
            def on_drop(event):
                files = self.root.tk.splitlist(event.data)  # handles spaces
                if files:
                    choose(files[0])

            drop_zone.drop_target_register(DND_FILES)
            drop_zone.dnd_bind("<<Drop>>", on_drop)

        tk.Button(win, text="Browse...", command=browse, width=16).pack(pady=(0, 16))

    # -- Main loop --
    def poll_commands(self):
        try:
            while True:
                cmd, arg = self.commands.get_nowait()
                if cmd == "change":
                    self.show_change_window()
                elif cmd == "load":
                    if not (self.current_video and same_path(self.current_video, arg)):
                        self.set_video(arg)
                elif cmd == "clear_recent":
                    self.recent = []
                    save_config(self.current_video, self.recent)
                    self.refresh_menu()
                elif cmd == "quit":
                    self.quit()
                    return
        except queue.Empty:
            pass
        self.root.after(100, self.poll_commands)

    def quit(self):
        self.tray.stop()
        self.wallpaper.stop()
        self.root.destroy()

    def run(self):
        self.tray.run_detached()
        self.root.after(100, self.poll_commands)
        try:
            self.root.mainloop()
        except KeyboardInterrupt:
            self.quit()


def main():
    video = sys.argv[1] if len(sys.argv) > 1 else load_last_video()
    App(video).run()


if __name__ == "__main__":
    main()