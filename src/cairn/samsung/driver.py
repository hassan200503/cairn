"""Windows driver checks and UAC-gated repair for Samsung Download Mode.

Heimdall needs Microsoft's WinUSB driver bound to the Samsung CDC interface
(VID 04E8, PID 685D). Windows normally binds Samsung's ``dg_ssudbus`` driver
instead; ``heimdall detect`` still succeeds under that driver, but any real
session (``print-pit``, flash, erase) fails with a libusb access error (HF-0005).
The repair runs in an elevated helper after the operator confirms the Windows
UAC prompt; it never touches a device write path and rebinds only the hardware
ID ``USB\\VID_04E8&PID_685D`` to the already-installed WinUSB package.
"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from cairn.core.errors import CairnError

DRIVER_HARDWARE_ID: Final = "USB\\VID_04E8&PID_685D"
# A trailing backslash matches only the composite Download-Mode node. Child
# interfaces (USB\VID_04E8&PID_685D&MI_xx\...) belong to other drivers such as
# Modem; selecting one made the fast probe report "Modem" instead of the
# composite node's real service (HF-0005).
DRIVER_INSTANCE_PREFIX: Final = DRIVER_HARDWARE_ID + "\\"
_CHECK_TIMEOUT_S: Final = 25
_CHECK_ATTEMPTS: Final = 2
_ELEVATED_TIMEOUT_S: Final = 300

_CHECK_SCRIPT: Final = r"""
$ErrorActionPreference = 'SilentlyContinue'
$dev = Get-PnpDevice -PresentOnly -Class USB | Where-Object {
    $_.InstanceId -like 'USB\VID_04E8&PID_685D\*'
} | Select-Object -First 1
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]$identity
$admin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $dev) {
    [pscustomobject]@{
        present = $false
        service = $null
        inf = $null
        description = $null
        is_admin = $admin
    } | ConvertTo-Json -Compress
    exit 0
}
$svcProp = Get-PnpDeviceProperty -InstanceId $dev.InstanceId `
    -KeyName 'DEVPKEY_Device_Service'
$svc = $svcProp.Data
$infProp = Get-PnpDeviceProperty -InstanceId $dev.InstanceId `
    -KeyName 'DEVPKEY_Device_DriverInfPath'
$inf = $infProp.Data
[pscustomobject]@{
    present = $true
    service = $svc
    inf = $inf
    description = $dev.FriendlyName
    is_admin = $admin
} | ConvertTo-Json -Compress
"""

_ELEVATED_SCRIPT: Final = r"""
param([Parameter(Mandatory = $true)][string]$ResultPath)
$ErrorActionPreference = 'Stop'
$result = [ordered]@{
    ok = $false; detail = ''; inf = $null; service = $null
    inf_source = $null; catalog = $null
}
$binderType = $null
function Write-CairnResult {
    try {
        $parent = Split-Path -Parent $ResultPath
        if ($parent -and -not (Test-Path -LiteralPath $parent)) {
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
        }
        $result | ConvertTo-Json -Compress | Set-Content -LiteralPath $ResultPath -Encoding UTF8
    }
    catch {
        # Last resort: report on stderr so the caller can still diagnose it.
        [Console]::Error.WriteLine($_.Exception.Message)
    }
}
function Test-CairnModelLine {
    param([string]$Text)
    # The INF must map the composite Download Mode hardware ID itself to an
    # install section. A file that merely mentions the string (for example
    # Samsung's ADB INF with USB\VID_04E8&PID_685D&ADB) matches no device and
    # makes UpdateDriverForPlugAndPlayDevices fail with Win32 error 259.
    return ($Text -match '(?im)^[^;\r\n=]+=[^,\r\n]+,\s*USB\\VID_04E8&PID_685D\s*(;.*)?$')
}
function New-CairnWinUsbInf {
    param([string]$PackageDir)
    if (Test-Path -LiteralPath $PackageDir) {
        Get-ChildItem -LiteralPath $PackageDir -File -ErrorAction SilentlyContinue |
            Remove-Item -Force -ErrorAction SilentlyContinue
    }
    else {
        New-Item -ItemType Directory -Path $PackageDir -Force | Out-Null
    }
    $path = Join-Path $PackageDir 'cairn_winusb_04e8_685d.inf'
    $infText = @'
[Version]
Signature = "$Windows NT$"
CatalogFile = cairn_winusb_04e8_685d.cat
Class = USBDevice
ClassGuid = {88BAE032-5A81-49f0-BC3D-A4FF138216D6}
Provider = %ProviderName%
PnpLockdown = 1
DriverVer = 12/29/2026,1.0.0.0

[Manufacturer]
%ProviderName% = CairnDevice, NTamd64

[CairnDevice.NTamd64]
%DeviceName% = CairnInstall, USB\VID_04E8&PID_685D

[CairnInstall]
Include = winusb.inf
Needs = WINUSB.NT

[CairnInstall.HW]
Include = winusb.inf
Needs = WINUSB.NT.HW

[CairnInstall.Services]
Include = winusb.inf
Needs = WINUSB.NT.Services

[Strings]
ProviderName = "Cairn"
DeviceName = "Samsung Download Mode WinUSB (04E8:685D)"
'@
    # SetupAPI copies the INF into the driver store only when its catalog
    # signature is valid. On Windows with Code Integrity enforced, an
    # unsigned generated INF fails with 0xE000022F (ni setupapi.dev.log:
    # "Driver package does not contain a catalog file, and Code Integrity is
    # enforced"). Keep the package directory to this INF so the catalog
    # hashes only the files Windows will import.
    [System.IO.File]::WriteAllText($path, $infText, [System.Text.Encoding]::ASCII)
    return $path
}
function Get-CairnSigningCertificate {
    $subject = 'CN=Cairn WinUSB Driver'
    $cert = Get-ChildItem 'Cert:\LocalMachine\My' -ErrorAction SilentlyContinue |
        Where-Object {
            $_.Subject -eq $subject -and $_.HasPrivateKey -and
            $_.NotAfter -gt (Get-Date).AddDays(1)
        } | Sort-Object NotAfter -Descending | Select-Object -First 1
    if ($cert) { return $cert }
    if (-not (Get-Command New-SelfSignedCertificate -ErrorAction SilentlyContinue)) {
        throw 'New-SelfSignedCertificate is not available to sign the WinUSB INF package.'
    }
    return New-SelfSignedCertificate -Type CodeSigningCert -Subject $subject `
        -CertStoreLocation 'Cert:\LocalMachine\My' -KeyUsage DigitalSignature `
        -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3') `
        -NotAfter (Get-Date).AddYears(3)
}
function Install-CairnTrustedCertificate {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
        [string]$CerPath)
    Export-Certificate -Cert $Certificate -FilePath $CerPath -Force | Out-Null
    foreach ($store in @('Root', 'TrustedPublisher')) {
        $location = 'Cert:\LocalMachine\' + $store
        $existing = Get-ChildItem $location -ErrorAction SilentlyContinue |
            Where-Object { $_.Thumbprint -eq $Certificate.Thumbprint }
        if (-not $existing) {
            Import-Certificate -FilePath $CerPath -CertStoreLocation $location | Out-Null
        }
    }
}
function New-CairnWinUsbCatalog {
    param([string]$InfPath, [string]$CerPath)
    $packageDir = Split-Path -Parent $InfPath
    $catalogPath = Join-Path $packageDir 'cairn_winusb_04e8_685d.cat'
    $cert = Get-CairnSigningCertificate
    Install-CairnTrustedCertificate -Certificate $cert -CerPath $CerPath
    if (Test-Path -LiteralPath $catalogPath) {
        Remove-Item -LiteralPath $catalogPath -Force
    }
    New-FileCatalog -Path $packageDir -CatalogFilePath $catalogPath -CatalogVersion 2.0 |
        Out-Null
    $signature = Set-AuthenticodeSignature -FilePath $catalogPath -Certificate $cert `
        -HashAlgorithm SHA256
    if ($signature.Status -ne 'Valid') {
        throw ('The generated WinUSB catalog could not be signed: ' +
            $signature.Status + ' ' + $signature.StatusMessage)
    }
    return $catalogPath
}
function Find-CairnWinUsbInf {
    $candidates = @()
    try {
        $infDir = 'C:\Windows\INF\oem*.inf'
        $oem = Get-ChildItem $infDir -ErrorAction SilentlyContinue
        $candidates += $oem | ForEach-Object { $_.FullName }
    }
    catch { }
    try {
        $storeRoot = 'C:\Windows\System32\DriverStore\FileRepository'
        $dirs = Get-ChildItem $storeRoot -Directory -Filter 'samsung_usb.inf_*' `
            -ErrorAction SilentlyContinue
        $candidates += $dirs | ForEach-Object { Join-Path $_.FullName 'samsung_usb.inf' }
    }
    catch { }
    foreach ($candidate in $candidates) {
        if (-not (Test-Path -LiteralPath $candidate)) { continue }
        try {
            $text = [System.IO.File]::ReadAllText($candidate)
        }
        catch {
            continue
        }
        if ((Test-CairnModelLine -Text $text) -and ($text -match '(?i)winusb')) {
            return $candidate
        }
    }
    return $null
}
try {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class CairnWinUsbBinder {
    [DllImport("newdev.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool UpdateDriverForPlugAndPlayDevicesW(
        IntPtr hwndParent,
        string HardwareId,
        string FullInfPath,
        uint InstallFlags,
        out bool RebootRequired
    );
}
"@
    $dev = Get-PnpDevice -PresentOnly -Class USB | Where-Object {
        $_.InstanceId -like 'USB\VID_04E8&PID_685D\*'
    } | Select-Object -First 1
    if (-not $dev) {
        throw 'No Samsung Download Mode USB device (04E8:685D) is connected.'
    }
    $svcProp = Get-PnpDeviceProperty -InstanceId $dev.InstanceId `
        -KeyName 'DEVPKEY_Device_Service'
    $svc = $svcProp.Data
    $result.service = $svc
    if ($svc -eq 'WinUSB') {
        $result.ok = $true
        $result.detail = 'WinUSB is already bound to the Samsung Download Mode interface.'
    }
    else {
        $inf = Find-CairnWinUsbInf
        if ($inf) {
            $result.inf_source = 'installed'
        }
        else {
            $packageDir = Join-Path (Split-Path -Parent $ResultPath) 'winusb_pkg'
            $inf = New-CairnWinUsbInf -PackageDir $packageDir
            $cerPath = Join-Path (Split-Path -Parent $ResultPath) 'cairn_winusb_signing.cer'
            $catalog = New-CairnWinUsbCatalog -InfPath $inf -CerPath $cerPath
            $result.inf_source = 'generated'
            $result.catalog = $catalog
        }
        $reboot = $false
        # INSTALLFLAG_FORCE (1) | INSTALLFLAG_NONINTERACTIVE (4). The UAC prompt
        # is the operator's confirmation. A generated INF uses only the inbox
        # WinUSB driver (winusb.inf/WINUSB.NT), so no third-party binary is added.
        $ok = [CairnWinUsbBinder]::UpdateDriverForPlugAndPlayDevicesW(
            [IntPtr]::Zero,
            'USB\VID_04E8&PID_685D',
            $inf,
            5,
            [ref]$reboot
        )
        if (-not $ok) {
            $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
            $hint = ''
            if ($err -eq 259) {
                $hint = ' The INF has no model for the composite hardware ID.'
            }
            elseif ($err -eq -536870353 -or $err -eq 0xE000022F) {
                $hint = ' Windows rejected the INF signature (Code Integrity is enforced).'
            }
            elseif ($err -eq 5 -or $err -eq 1223) {
                $hint = ' Windows refused the driver update (elevation or policy).'
            }
            $detail = 'WinUSB rebind failed (Win32 error ' + $err + '; INF ' + $inf
            $detail = $detail + '; source ' + $result.inf_source + ').' + $hint
            $detail = $detail + ' Run Zadig once (WinUSB) if the error persists.'
            throw $detail
        }
        Start-Sleep -Seconds 1
        $afterProp = Get-PnpDeviceProperty -InstanceId $dev.InstanceId `
            -KeyName 'DEVPKEY_Device_Service'
        $svcAfter = $afterProp.Data
        $result.service = $svcAfter
        if ($svcAfter -ne 'WinUSB') {
            throw "Driver update returned success but the bound service is '$svcAfter'."
        }
        $result.ok = $true
        $result.inf = $inf
        $result.detail = 'WinUSB is now bound to the Samsung Download Mode interface.'
    }
}
catch {
    $result.ok = $false
    $result.detail = $_.Exception.Message
}
finally {
    Write-CairnResult
}
"""


class DriverRepairError(CairnError):
    code = "SAMSUNG_DRIVER_REPAIR_ERROR"


@dataclass(frozen=True, slots=True)
class DriverStatus:
    platform: str
    supported: bool
    present: bool
    service: str | None
    inf: str | None
    description: str | None
    is_admin: bool
    is_winusb: bool
    detail: str

    def to_dict(self) -> dict[str, object]:
        return {
            "platform": self.platform,
            "supported": self.supported,
            "present": self.present,
            "service": self.service,
            "inf": self.inf,
            "description": self.description,
            "is_admin": self.is_admin,
            "is_winusb": self.is_winusb,
            "detail": self.detail,
        }


def _powershell_exe() -> str:
    root = os.environ.get("SYSTEMROOT", r"C:\Windows")
    candidate = Path(root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    if candidate.is_file():
        return str(candidate)
    found = shutil.which("powershell.exe")
    if found:
        return found
    raise DriverRepairError("Windows PowerShell was not found on this host")


def _run_powershell(script: str, *, timeout_s: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed PowerShell path and constant script
        [_powershell_exe(), "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
        check=False,
    )


def _parse_check_output(text: str, *, admin: bool) -> DriverStatus:
    raw = text.strip()
    if not raw:
        raise DriverRepairError("Windows driver check returned no output")
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise DriverRepairError(f"Windows driver check returned invalid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise DriverRepairError("Windows driver check returned a non-object payload")
    present = payload.get("present") is True
    service_raw = payload.get("service")
    service = service_raw.strip() if isinstance(service_raw, str) and service_raw.strip() else None
    inf_raw = payload.get("inf")
    inf = inf_raw.strip() if isinstance(inf_raw, str) and inf_raw.strip() else None
    desc_raw = payload.get("description")
    description = desc_raw.strip() if isinstance(desc_raw, str) and desc_raw.strip() else None
    is_admin = payload.get("is_admin") is True
    is_winusb = present and (service or "").lower() == "winusb"
    if not present:
        detail = "No Samsung Download Mode USB device (04E8:685D) is present."
    elif is_winusb:
        detail = "WinUSB is bound to the Samsung Download Mode interface."
    else:
        detail = (
            f"Samsung Download Mode is bound to {service or 'an unknown driver'}; "
            "WinUSB is required for Heimdall sessions (HF-0005)."
        )
    return DriverStatus(
        platform="win32",
        supported=True,
        present=present,
        service=service,
        inf=inf,
        description=description,
        is_admin=is_admin or admin,
        is_winusb=is_winusb,
        detail=detail,
    )


def _is_windows() -> bool:
    return sys.platform == "win32"


def _is_admin_windows() -> bool:
    if not _is_windows():
        return False
    try:
        import ctypes

        windll = getattr(ctypes, "windll", None)
        if windll is None:
            return False
        return bool(windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


class _Guid(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _SpDevInfoData(ctypes.Structure):
    _fields_ = [
        ("cbSize", ctypes.c_uint32),
        ("ClassGuid", _Guid),
        ("DevInst", ctypes.c_uint32),
        ("Reserved", ctypes.c_void_p),
    ]


def _matches_download_interface(instance_id: str) -> bool:
    return instance_id.upper().startswith(DRIVER_INSTANCE_PREFIX.upper())


def _fast_driver_probe() -> dict[str, object] | None:
    """Enumerate present USB nodes through SetupAPI (milliseconds, no shell).

    The PowerShell PnP scan can take seconds and can time out while the phone is
    entering Download Mode, which delayed or stopped the approved real phase.
    SetupAPI returns only connected devices and the bound service directly.
    """
    if not _is_windows():
        return None
    try:
        import ctypes

        dll_factory = getattr(ctypes, "WinDLL", None)
        if dll_factory is None:
            return None
        setupapi = dll_factory("setupapi", use_last_error=True)
        setupapi.SetupDiGetClassDevsW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
        ]
        setupapi.SetupDiGetClassDevsW.restype = ctypes.c_void_p
        setupapi.SetupDiEnumDeviceInfo.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(_SpDevInfoData),
        ]
        setupapi.SetupDiEnumDeviceInfo.restype = ctypes.c_int
        setupapi.SetupDiGetDeviceInstanceIdW.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_SpDevInfoData),
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        setupapi.SetupDiGetDeviceInstanceIdW.restype = ctypes.c_int
        setupapi.SetupDiGetDeviceRegistryPropertyW.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_SpDevInfoData),
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        setupapi.SetupDiGetDeviceRegistryPropertyW.restype = ctypes.c_int
        setupapi.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]
        setupapi.SetupDiDestroyDeviceInfoList.restype = ctypes.c_int
        flags = 0x2 | 0x4  # DIGCF_PRESENT | DIGCF_ALLCLASSES
        handle = setupapi.SetupDiGetClassDevsW(None, "USB", None, flags)
        if not handle or handle == ctypes.c_void_p(-1).value:
            return None
        matches: list[tuple[str, str | None, str | None]] = []
        try:
            index = 0
            while True:
                info = _SpDevInfoData()
                info.cbSize = ctypes.sizeof(_SpDevInfoData)
                if not setupapi.SetupDiEnumDeviceInfo(handle, index, ctypes.byref(info)):
                    break
                index += 1
                id_buffer = ctypes.create_unicode_buffer(512)
                required = ctypes.c_uint32(0)
                if not setupapi.SetupDiGetDeviceInstanceIdW(
                    handle, ctypes.byref(info), id_buffer, 512, ctypes.byref(required)
                ):
                    continue
                instance_id = id_buffer.value
                if not _matches_download_interface(instance_id):
                    continue
                service_buffer = ctypes.create_unicode_buffer(256)
                prop_type = ctypes.c_uint32(0)
                service_ok = setupapi.SetupDiGetDeviceRegistryPropertyW(
                    handle,
                    ctypes.byref(info),
                    0x4,  # SPDRP_SERVICE
                    ctypes.byref(prop_type),
                    service_buffer,
                    ctypes.sizeof(service_buffer),
                    ctypes.byref(required),
                )
                desc_buffer = ctypes.create_unicode_buffer(512)
                desc_ok = setupapi.SetupDiGetDeviceRegistryPropertyW(
                    handle,
                    ctypes.byref(info),
                    0x0,  # SPDRP_DEVICEDESC
                    ctypes.byref(prop_type),
                    desc_buffer,
                    ctypes.sizeof(desc_buffer),
                    ctypes.byref(required),
                )
                matches.append(
                    (
                        instance_id,
                        service_buffer.value if service_ok else None,
                        desc_buffer.value if desc_ok else None,
                    )
                )
        finally:
            setupapi.SetupDiDestroyDeviceInfoList(handle)
        admin = _is_admin_windows()
        if not matches:
            return {
                "present": False,
                "service": None,
                "inf": None,
                "description": None,
                "is_admin": admin,
                "probe": "setupapi",
            }
        # Prefer a present WinUSB node when Windows keeps both driver nodes.
        selected = next(
            (item for item in matches if (item[1] or "").lower() == "winusb"), matches[0]
        )
        return {
            "present": True,
            "service": selected[1],
            "inf": None,
            "description": selected[2],
            "is_admin": admin,
            "probe": "setupapi",
            "present_nodes": len(matches),
        }
    except Exception:
        # Any SetupAPI problem falls back to the PowerShell probe; the caller
        # never treats a failed fast probe as device evidence.
        return None


def check_download_driver() -> DriverStatus:
    """Read-only check for the Samsung Download Mode interface.

    Uses the fast SetupAPI probe first; falls back to a bounded PowerShell
    probe with one retry on a transient timeout so a slow shell does not stop
    the approved real phase by itself.
    """
    if not _is_windows():
        return DriverStatus(
            platform=sys.platform,
            supported=False,
            present=False,
            service=None,
            inf=None,
            description=None,
            is_admin=False,
            is_winusb=False,
            detail="Automatic driver repair is implemented for Windows only.",
        )
    probe = _fast_driver_probe()
    if probe is not None:
        return _parse_check_output(json.dumps(probe), admin=probe.get("is_admin") is True)
    last_error: str = ""
    completed: subprocess.CompletedProcess[str] | None = None
    for attempt in range(_CHECK_ATTEMPTS):
        try:
            completed = _run_powershell(_CHECK_SCRIPT, timeout_s=_CHECK_TIMEOUT_S)
        except (OSError, subprocess.TimeoutExpired) as exc:
            last_error = str(exc)
            completed = None
            if attempt + 1 < _CHECK_ATTEMPTS:
                time.sleep(0.25)
                continue
            break
        if completed.returncode == 0:
            break
        last_error = completed.stderr.strip() or completed.stdout.strip() or "unknown error"
    if completed is None or completed.returncode != 0:
        raise DriverRepairError(f"Windows driver check failed: {last_error or 'unknown error'}")
    return _parse_check_output(completed.stdout, admin=False)


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temp_name = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    temp = Path(temp_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    finally:
        if temp.exists():
            temp.unlink(missing_ok=True)


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _windows_arg(value: str) -> str:
    return '"' + value.replace('"', '\\"') + '"'


def _elevate_driver_command(powershell: str, script_path: Path, result_path: Path) -> str:
    """Build the outer command that launches the helper with one UAC prompt.

    ``Start-Process -ArgumentList`` needs one properly quoted command-line
    string. A bare ``@(-NoProfile -ExecutionPolicy ...)`` array made PowerShell
    parse ``-NoProfile`` as a command name (the HF-0005 repair blocker). The
    ``try``/``catch`` around ``-PassThru`` makes a cancelled UAC prompt or a
    launch failure return a non-zero exit code and a stderr message instead of
    silently exiting 0 with no result file.
    """
    child_args = " ".join(
        [
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            _windows_arg(str(script_path)),
            "-ResultPath",
            _windows_arg(str(result_path)),
        ]
    )
    return (
        "$ErrorActionPreference = 'Stop'; "
        "try { "
        f"$p = Start-Process -FilePath {_ps_quote(powershell)} "
        f"-ArgumentList {_ps_quote(child_args)} -Verb RunAs -Wait -WindowStyle Hidden -PassThru; "
        "exit $p.ExitCode "
        "} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }"
    )


def repair_download_driver(
    state_dir: Path, *, timeout_s: int = _ELEVATED_TIMEOUT_S
) -> dict[str, object]:
    """Bind WinUSB to the Samsung Download Mode interface through a UAC prompt.

    The helper is written under the state directory, launched with
    ``Start-Process -Verb RunAs``, and writes one JSON result. The operator's
    only action is confirming the Windows elevation prompt. On success the
    caller gets the verified post-repair driver status; nothing is reported as
    repaired unless the bound service is WinUSB afterwards.
    """
    if not _is_windows():
        raise DriverRepairError("Automatic driver repair is implemented for Windows only.")
    before = check_download_driver()
    if before.is_winusb:
        return {
            "ok": True,
            "already_winusb": True,
            "detail": before.detail,
            "driver": before.to_dict(),
        }
    if not before.present:
        return {
            "ok": False,
            "already_winusb": False,
            "detail": before.detail,
            "driver": before.to_dict(),
        }
    repair_dir = Path(state_dir) / "flash"
    script_path = repair_dir / "repair_download_driver.ps1"
    result_path = repair_dir / "driver_repair_result.json"
    _atomic_write(script_path, _ELEVATED_SCRIPT)
    result_path.unlink(missing_ok=True)
    powershell = _powershell_exe()
    completed: subprocess.CompletedProcess[str]
    if before.is_admin:
        completed = subprocess.run(  # noqa: S603 - fixed path, state-dir script
            [
                powershell,
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(script_path),
                "-ResultPath",
                str(result_path),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
        )
        if completed.returncode != 0 and not result_path.exists():
            detail = completed.stderr.strip() or completed.stdout.strip() or "helper failed"
            raise DriverRepairError(f"elevated driver helper failed: {detail}")
    else:
        elevate = _elevate_driver_command(powershell, script_path, result_path)
        try:
            completed = subprocess.run(  # noqa: S603 - fixed PowerShell, constant args
                [
                    powershell,
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    elevate,
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise DriverRepairError(
                "elevated driver repair timed out waiting for the UAC prompt or helper"
            ) from exc
        if completed.returncode != 0 and not result_path.exists():
            detail = completed.stderr.strip() or completed.stdout.strip() or "UAC denied or failed"
            return {
                "ok": False,
                "already_winusb": False,
                "detail": f"Windows elevation was not completed: {detail}",
                "driver": before.to_dict(),
            }
    helper_payload: dict[str, object] | None = None
    for _ in range(10):
        if result_path.is_file():
            try:
                raw = json.loads(result_path.read_text(encoding="utf-8-sig"))
            except (OSError, json.JSONDecodeError):
                raw = None
            if isinstance(raw, dict):
                helper_payload = raw
                break
        time.sleep(0.15)
    if helper_payload is None:
        # The helper may have succeeded on a host where its result file could
        # not be delivered (for example a separate elevated Windows account).
        # Verify the actual binding before reporting a blocker, and include the
        # launcher diagnostics so a real failure is actionable.
        for _ in range(6):
            after_probe = check_download_driver()
            if after_probe.is_winusb:
                return {
                    "ok": True,
                    "already_winusb": False,
                    "detail": (
                        "WinUSB is bound to the Samsung Download Mode interface; "
                        "the elevated helper result file was not delivered."
                    ),
                    "driver": after_probe.to_dict(),
                }
            time.sleep(0.5)
        diagnostics = " ".join(
            part
            for part in (
                completed.stderr.strip(),
                completed.stdout.strip(),
                f"exit code {completed.returncode}",
            )
            if part
        )
        raise DriverRepairError(
            "elevated driver helper returned no result"
            + (f" ({diagnostics[:400]})" if diagnostics else "")
            + ". Confirm the Windows UAC prompt; if it was cancelled, click Approve again."
        )
    helper_ok = helper_payload.get("ok") is True
    helper_detail = str(helper_payload.get("detail") or "").strip()
    # Re-check independently. A helper claim alone is not proof of the binding.
    after = before
    for _ in range(10):
        after = check_download_driver()
        if after.is_winusb:
            break
        time.sleep(0.75)
    if helper_ok and after.is_winusb:
        return {
            "ok": True,
            "already_winusb": False,
            "detail": helper_detail or after.detail,
            "driver": after.to_dict(),
        }
    detail = helper_detail or "WinUSB did not bind to the Samsung Download Mode interface."
    if after.is_winusb:
        detail = "WinUSB bound, but the helper reported an error; re-check required."
    return {
        "ok": False,
        "already_winusb": False,
        "detail": detail,
        "driver": after.to_dict(),
    }
