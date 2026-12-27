# HomeGuard remote control: the names and places of what the front window shows, as JSON.
# A screenshot can't pass through Home Assistant's text-only tools; this can. ASCII only: Windows
# PowerShell reads a script without a BOM in the ANSI code page.
param([Parameter(Mandatory = $true)] [string]$Out)
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
# The first window is taken from compiled code: only then does Windows load the readers for old-style text fields and
# buttons (from PowerShell itself they stay nameless panes).
Add-Type -ReferencedAssemblies UIAutomationClient, UIAutomationTypes, WindowsBase -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Windows.Automation;
public static class HGScreen {
    [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    public static AutomationElement Front() {
        SetProcessDPIAware();
        IntPtr h = GetForegroundWindow();
        AutomationElement root = AutomationElement.RootElement;
        return h == IntPtr.Zero ? root : AutomationElement.FromHandle(h);
    }
}
'@
$root = [HGScreen]::Front()
$A = [System.Windows.Automation.AutomationElement]
$V = [System.Windows.Automation.ValuePattern]

$req = New-Object System.Windows.Automation.CacheRequest
foreach ($p in $A::NameProperty, $A::ControlTypeProperty, $A::BoundingRectangleProperty, $A::IsOffscreenProperty,
    $A::IsPasswordProperty, $A::IsEnabledProperty, $A::HasKeyboardFocusProperty, $V::ValueProperty) { $req.Add($p) }
$req.AutomationElementMode = [System.Windows.Automation.AutomationElementMode]::None

$visible = New-Object System.Windows.Automation.PropertyCondition($A::IsOffscreenProperty, $false)
$control = New-Object System.Windows.Automation.PropertyCondition($A::IsControlElementProperty, $true)
$cond = New-Object System.Windows.Automation.AndCondition($visible, $control)

function Read-Items($from, $scope, $max) {
    $scoped = $req.Activate()
    try { $found = $from.FindAll($scope, $cond) } finally { $scoped.Dispose() }
    $n = 0
    foreach ($e in $found) {
        $c = $e.Cached
        $r = $c.BoundingRectangle
        if ($r.IsEmpty -or $r.Width -lt 2 -or $r.Height -lt 2) { continue }
        $type = $c.ControlType.ProgrammaticName -replace '^ControlType\.', ''
        $value = $e.GetCachedPropertyValue($V::ValueProperty, $true)
        $value = if ($c.IsPassword -or $value -isnot [string]) { '' } else { $value }
        $name = [string]$c.Name
        if (-not $name -and -not $value -and $type -notin 'Edit', 'Button', 'ComboBox', 'CheckBox') { continue }
        $item = [ordered]@{ type = $type; name = $name.Substring(0, [Math]::Min(150, $name.Length))
            x = [int]($r.X + $r.Width / 2); y = [int]($r.Y + $r.Height / 2) }
        if ($value -and $value -ne $name) { $item.value = $value.Substring(0, [Math]::Min(150, $value.Length)) }
        if ($c.IsPassword) { $item.password = $true }
        if (-not $c.IsEnabled) { $item.disabled = $true }
        if ($c.HasKeyboardFocus) { $item.focused = $true }
        $item
        $n++
        if ($n -ge $max) { break }
    }
}

$scope = [System.Windows.Automation.TreeScope]
$items = @(Read-Items $root $scope::Descendants 200)
$windows = @(Read-Items $A::RootElement $scope::Children 25)
$res = [ordered]@{ items = $items; windows = $windows }
$dbg = @($root.FindAll($scope::Subtree, [System.Windows.Automation.Condition]::TrueCondition) | Select-Object -First 12 | ForEach-Object {
    "$($_.Current.ControlType.ProgrammaticName) '$($_.Current.Name)' $($_.Current.ClassName) [$($_.Current.BoundingRectangle)] off=$($_.Current.IsOffscreen) ctl=$($_.Current.IsControlElement)" })
$res.debug = $dbg
if ($items.Count -ge 200) { $res.more = $true }
[IO.File]::WriteAllText($Out, ($res | ConvertTo-Json -Depth 4 -Compress), (New-Object Text.UTF8Encoding $false))
