param(
    [string] $Exe = 'C:\git\registry_cleaner\src\RegistryCleaner.Gui\bin\Release\net11.0-windows\RegistryCleaner.exe'
)

# Counts how many rows of the findings table actually carry their data, over
# time. The question this answers is whether the table is slow to fill or
# broken.

$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes

$process = Start-Process -FilePath $Exe -PassThru
Start-Sleep -Seconds 5

$root = [System.Windows.Automation.AutomationElement]::RootElement
$window = $root.FindFirst([System.Windows.Automation.TreeScope]::Children,
    (New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::ProcessIdProperty, $process.Id)))

$scan = $window.FindFirst([System.Windows.Automation.TreeScope]::Descendants,
    (New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::NameProperty, 'Scan')))

$scan.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
Write-Output 'scan started'

function Measure-Table($window) {
    $grid = $null

    foreach ($child in $window.FindAll([System.Windows.Automation.TreeScope]::Descendants,
                [System.Windows.Automation.Condition]::TrueCondition)) {
        if ($child.Current.ControlType -eq [System.Windows.Automation.ControlType]::DataGrid) {
            $grid = $child
            break
        }
    }

    if ($null -eq $grid) { return 'no grid' }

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

    return "rows=$($items.Count) populated=$populated"
}

$deadline = (Get-Date).AddSeconds(220)

while ((Get-Date) -lt $deadline) {
    $line = Measure-Table $window
    Write-Output ("{0:HH:mm:ss}  {1}" -f (Get-Date), $line)

    if ($line -like '*populated=111*' -or $line -like '*populated=113*') { break }

    Start-Sleep -Seconds 10
}

$process.CloseMainWindow() | Out-Null
Start-Sleep -Seconds 2
if (-not $process.HasExited) { $process.Kill() }
