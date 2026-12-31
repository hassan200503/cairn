# Screen Capture for a Connected Device

This document describes the read-only screen capture tool (`cairn screenshot`
and the `capture_screenshot` agent tool). It is separate from flashing. It never
sends input, unlocks a screen, or bypasses USB-debugging authorization.

## What is possible in each device state

| Device state | ADB capture | External camera/inbox | Notes |
|---|---|---|---|
| Booted Android, USB debugging authorized | Yes | Yes | `adb exec-out screencap -p` returns a real PNG |
| Booted Android, screen locked, USB debugging authorized | Yes | Yes | `screencap` reads the framebuffer; lock state does not need to be bypassed |
| Booted Android, USB debugging off or not authorized | No | Yes | ADB reports `unauthorized`; Cairn reports the exact blocker and remedy |
| Recovery with authorized ADB (for example TWRP) | Yes | Yes | ADB state `recovery` is attempted with the same command |
| Fastboot / bootloader | No | Yes | Fastboot has no screen framebuffer API |
| Samsung Download mode | No | Yes | Odin/Heimdall protocol has no screen capture command |
| Phone powered off | No | Yes (if camera still has a view) | USB cannot power on an off phone |

Cairn does not bypass a forgotten lock screen, FRP, bootloader authentication,
or USB-debugging authorization. Those are security boundaries, not blockers to
work around.

## Capture backends

The tool tries backends in this order and reports every blocker if all fail:

1. **adb** (`AdbScreenshotTransport`): read-only `screencap -p` on a booted or
   recovery device in adb state `device` or `recovery`. It retries once after
   `adb reconnect offline` for an `offline` device.
2. **external-inbox** (`ExternalInboxTransport`): the newest `*.png` file in
   the inbox directory (`--inbox`, `CAIRN_SCREEN_INBOX`, or
   `<out>/inbox`). Any legitimate capture method can write here: HDMI capture
   card, USB camera script, operator copy, or a second phone.
3. **uvc-camera** (`FfmpegCameraTransport`): one PNG frame from a UVC/HDMI
   camera through a pinned ffmpeg (`--camera`, `--camera-format`, `--ffmpeg`,
   `CAIRN_CAMERA`, `CAIRN_CAMERA_URL`). It works in Download mode and on a
   locked screen because it views the physical screen.
4. **http-camera** (`HttpCameraTransport`): one PNG snapshot from an
   operator-configured HTTP URL (`--http-camera`, `CAIRN_CAMERA_URL`).
5. **simulated** (`SimulatedScreenshotTransport`): only with `--simulate`;
   every result is marked `SIMULATED`.

New transports implement the small `ScreenCaptureBackend` protocol and join
the same manager; no shell strings, URLs, or camera names come from model
arguments.

## Image handling

- Output must be a PNG with a valid IHDR and bounded dimensions (at most
  20000x20000) and size (at most 25 MiB).
- Text, EXIF, and time metadata chunks are removed before the frame is saved.
- Output filenames are serial-free: `screen-<UTC>-<sha256prefix>.png`.
- Device output contains a truncated serial hash, never the raw serial.
- The result records backend, dimensions, SHA-256, device model, Android
  release, wakefulness when available, adb/ffmpeg version, and read-only flags.

## Commands

```console
uv run cairn screenshot --list
uv run cairn screenshot --out shots --json
uv run cairn screenshot --camera "USB Camera" --ffmpeg C:/tools/ffmpeg.exe --out shots
uv run cairn screenshot --http-camera http://192.168.1.50/capture.png --out shots
uv run cairn screenshot --inbox shots/inbox --out shots
uv run cairn screenshot --simulate tests/fixtures/screen.png --out shots --json
```

The agent tool `capture_screenshot` accepts only an optional `serial`; output
paths and capture backends are chosen by the service, not by the model.

## Real verification recorded on this host (2026-12-31)

- Device: Samsung Galaxy A05 (`SM-A055F`, Android 15, 720x1600).
- Raw adb capture while booted and authorized:
  `adb -s <serial> exec-out screencap -p` produced a 540,704-byte PNG,
  SHA-256 `0ec215882f974a10b8843f7b163c5dc42e832924a529fda672ebf0b6261bc0c5`.
  This frame was also used to test the Cairn external-inbox fallback.
- The phone later entered Samsung Download mode (USB `04E8:685D`). `adb
  devices -l` then listed no device. `uv run cairn screenshot --inbox ... --out
  ... --json` returned `ok=true`, backend `external-inbox`, 720x1600, the same
  SHA-256, and wrote the PNG. This records the real Download-mode fallback with
  the earlier real device frame; it is not a new camera photograph.
- `uv run cairn screenshot --json` in Download mode with no inbox returned
  `ok=false` and blockers for adb (`NO_DEVICE`) and inbox (`INBOX_MISSING`),
  with the no-bypass policy in `capture_backends`.
- Unit tests `tests/test_screenshot.py` cover adb success, unauthorized,
  offline reconnect, recovery state, PNG metadata stripping, external-inbox
  fallback, ffmpeg camera argv, HTTP camera success/failure, CLI, service, and
  the agent tool argument restriction.
- Not verified on this host: live ffmpeg camera capture (ffmpeg is not
  installed) and live HTTP camera capture (no camera URL configured). The live
  model call to the configured provider timed out after 180 s during this
  session; model tool use is covered by unit tests, not a live provider trace.
