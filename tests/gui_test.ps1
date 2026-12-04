# Прогоняет окно программы без участия человека: нажимает кнопки и печатает результат.
# Вызывается из mock_test.py.
param(
    [string]$ToolPath = '',
    [int]$Port = 16100,
    [string]$Steps = '',
    [string]$Screenshot = ''
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
if (-not $ToolPath) { $ToolPath = Join-Path $PSScriptRoot '..\epson-reset.ps1' }

. $ToolPath -Action load -Ip 127.0.0.1 -Port $Port -Yes

function Show-Window {
    'header: ' + $script:Ui.Header.Text
    foreach ($name in 'Check', 'Temp', 'Full', 'Restore') { '{0} enabled: {1}' -f $name, $script:Ui[$name].Enabled }
}

$form = New-MainForm
$form.StartPosition = 'Manual'
$form.Location = New-Object System.Drawing.Point(-4000, 0)
$form.Show()
[System.Windows.Forms.Application]::DoEvents()
'== start'
Show-Window

if ($Screenshot) {
    $form.Refresh()
    [System.Windows.Forms.Application]::DoEvents()
    $bitmap = New-Object System.Drawing.Bitmap($form.Width, $form.Height)
    $form.DrawToBitmap($bitmap, (New-Object System.Drawing.Rectangle(0, 0, $form.Width, $form.Height)))
    $bitmap.Save($Screenshot, [System.Drawing.Imaging.ImageFormat]::Png)
    $bitmap.Dispose()
}

foreach ($step in @($Steps -split ',' | Where-Object { $_ })) {
    "== $step"
    $script:Ui[$step].PerformClick()
    [System.Windows.Forms.Application]::DoEvents()
    Show-Window
}
'== log'
$script:Ui.Log.Text
$form.Close()
