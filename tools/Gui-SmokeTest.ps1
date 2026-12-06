param(
    [string] $Exe = 'C:\git\registry_cleaner\src\RegistryCleaner.Gui\bin\Release\net11.0-windows\RegistryCleaner.exe',
    [string] $Out = 'C:\git\registry_cleaner\src\RegistryCleaner.Gui\bin\Release\net11.0-windows\gui-shot.png',
    [switch] $Scan
)

# Launches the GUI, optionally presses Scan, and writes a picture of its window.
# Used to check that the interface actually renders.

$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes

Add-Type @"
using System;
using System.Runtime.InteropServices;

public static class Native
{
    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int Left, Top, Right, Bottom; }

    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdcBlt, uint nFlags);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
}
"@

function Save-Window([IntPtr] $handle, [string] $path) {
    $rect = New-Object Native+RECT
    [Native]::GetWindowRect($handle, [ref]$rect) | Out-Null

    $width = $rect.Right - $rect.Left
    $height = $rect.Bottom - $rect.Top

    $bitmap = New-Object System.Drawing.Bitmap $width, $height
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    $hdc = $graphics.GetHdc()

    # 2 = PW_RENDERFULLCONTENT, which captures the window even behind others.
    [Native]::PrintWindow($handle, $hdc, 2) | Out-Null

    $graphics.ReleaseHdc($hdc)
    $graphics.Dispose()

    $bitmap.Save($path, [System.Drawing.Imaging.ImageFormat]::Png)
    $bitmap.Dispose()
}

function Find-ScanButton($window) {
    $condition = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::NameProperty, 'Scan')

    return $window.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $condition)
}

function Wait-ForScan($window, [int] $seconds) {
    # The header says how many findings there are once the scan is done.
    $deadline = (Get-Date).AddSeconds($seconds)

    while ((Get-Date) -lt $deadline) {
        foreach ($element in $window.FindAll([System.Windows.Automation.TreeScope]::Descendants,
                    (New-Object System.Windows.Automation.PropertyCondition(
                        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
                        [System.Windows.Automation.ControlType]::Text)))) {
            if ($element.Current.Name -like '*findings*') {
                return $element.Current.Name
            }
        }

        Start-Sleep -Milliseconds 500
    }

    return $null
}

function Wait-ForTable($window, [int] $seconds) {
    # The table fills itself in over a moment or two after the scan finishes, so
    # the picture is only worth taking once every row carries its data.
    $deadline = (Get-Date).AddSeconds($seconds)

    while ((Get-Date) -lt $deadline) {
        $grid = $null

        foreach ($child in $window.FindAll([System.Windows.Automation.TreeScope]::Descendants,
                    [System.Windows.Automation.Condition]::TrueCondition)) {
            if ($child.Current.ControlType -eq [System.Windows.Automation.ControlType]::DataGrid) {
                $grid = $child
                break
            }
        }

        if ($null -ne $grid) {
            $items = $grid.FindAll([System.Windows.Automation.TreeScope]::Descendants,
                (New-Object System.Windows.Automation.PropertyCondition(
                    [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
                    [System.Windows.Automation.ControlType]::DataItem)))

            $populated = 0

            foreach ($item in $items) {
                $texts = $item.FindAll([System.Windows.Automation.TreeScope]::Descendants,
                    (New-Object System.Windows.Automation.PropertyCondition(
                        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
                        [System.Windows.Automation.ControlType]::Text)))

                if ($texts.Count -gt 3) { $populated++ }
            }

            if ($items.Count -gt 0 -and $populated -eq $items.Count) {
                return "rows=$($items.Count)"
            }
        }

        Start-Sleep -Milliseconds 500
    }

    return 'the table never filled'
}

$process = Start-Process -FilePath $Exe -PassThru
Write-Output "started pid $($process.Id)"

Start-Sleep -Seconds 5

$handle = $process.MainWindowHandle

if ($handle -eq [IntPtr]::Zero) {
    throw 'The application did not open a window.'
}

[Native]::ShowWindow($handle, 3) | Out-Null
[Native]::SetForegroundWindow($handle) | Out-Null
Start-Sleep -Milliseconds 800

if ($Scan) {
    $root = [System.Windows.Automation.AutomationElement]::RootElement
    $windowCondition = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::ProcessIdProperty, $process.Id)
    $window = $root.FindFirst([System.Windows.Automation.TreeScope]::Children, $windowCondition)

    if ($null -eq $window) { throw 'The window was not found.' }

    $button = Find-ScanButton $window

    if ($null -eq $button) { throw 'The Scan button was not found.' }

    $button.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
    Write-Output 'scan started'

    $header = Wait-ForScan $window 240
    Write-Output "scan finished: $header"

    # The table fills itself in over a moment or two after the scan finishes, so
    # wait until every row carries its data before taking the picture.
    Write-Output "table: $(Wait-ForTable $window 60)"
}

Save-Window $handle $Out
Write-Output "saved $Out"

$process.CloseMainWindow() | Out-Null
Start-Sleep -Seconds 2
if (-not $process.HasExited) { $process.Kill() }
Write-Output 'closed'
