<#
  Epson L3250: состояние и сброс счётчика впитывающей подкладки (памперса) по сети.
  Работает в обычном Windows PowerShell, устанавливать ничего не нужно.
  Обычный запуск: двойной клик по START.cmd (открывается окно с кнопками).
  Из консоли: -Action menu | status | temp | full | restore
  Команды и адреса памяти: открытый проект Ircama/epson_print_conf и база devices.xml (секция L3250).
#>
param(
    [string]$Ip = '',
    [int]$Port = 161,
    [ValidateSet('gui', 'menu', 'status', 'temp', 'full', 'restore', 'load')]
    [string]$Action = 'gui',
    [string]$BackupFile = '',
    [switch]$Yes
)

$ErrorActionPreference = 'Stop'
$script:PrinterIp = $Ip
$script:PrinterPort = $Port
$script:Model = ''
$script:Ui = $null
$script:LastState = $null
$script:EepromOpen = $false

$CtrlPrefix = '1.3.6.1.4.1.1248.1.2.2.44.1.1.2.1'
$ModelOid = '1.3.6.1.2.1.25.3.2.1.3.1'
$StatusOid = '1.3.6.1.4.1.1248.1.2.2.1.1.1.4.1'
$SerialOid = '1.3.6.1.2.1.43.5.1.1.17.1'
$ReadKey = @(74, 54)
$WriteKey = [System.Text.Encoding]::ASCII.GetBytes('Nbsjcbzb')

# Адрес и новое значение (L3250, раздел waste/reset)
$ResetPlan = @(
    @(0x30, 0x00), @(0x31, 0x00), @(0x2F, 0x00),
    @(0x34, 0x00), @(0x35, 0x00), @(0x36, 0x5E),
    @(0x32, 0x00), @(0x33, 0x00), @(0x37, 0x5E),
    @(0x1C, 0x00), @(0xFC, 0x00), @(0xFD, 0x00),
    @(0xFE, 0x00), @(0xFF, 0x5E)
)
$CommitAddress = 0x100   # после обнуления счётчиков у этого байта снимается бит 0

# ---------- Вывод: в консоль или в окно ----------

function Write-Msg {
    param([string]$Text = '', [string]$ForegroundColor = '')
    if ($script:Ui) {
        $script:Ui.Log.AppendText($Text + [Environment]::NewLine)
        [System.Windows.Forms.Application]::DoEvents()
    }
    elseif ($ForegroundColor) { Write-Host $Text -ForegroundColor $ForegroundColor }
    else { Write-Host $Text }
}

# ---------- SNMP ----------

function ConvertTo-Tlv {
    param([int]$Tag, [byte[]]$Content)
    $ms = New-Object System.IO.MemoryStream
    $ms.WriteByte($Tag)
    $n = 0
    if ($null -ne $Content) { $n = $Content.Length }
    if ($n -lt 128) { $ms.WriteByte($n) }
    elseif ($n -lt 256) { $ms.WriteByte(0x81); $ms.WriteByte($n) }
    else { $ms.WriteByte(0x82); $ms.WriteByte(($n -shr 8) -band 0xFF); $ms.WriteByte($n -band 0xFF) }
    if ($n -gt 0) { $ms.Write($Content, 0, $n) }
    return , $ms.ToArray()
}

function ConvertTo-OidBytes {
    param([string]$Oid)
    $arcs = @($Oid.Split('.') | ForEach-Object { [int]$_ })
    $list = New-Object System.Collections.Generic.List[byte]
    $list.Add([byte](40 * $arcs[0] + $arcs[1]))
    for ($i = 2; $i -lt $arcs.Count; $i++) {
        $v = $arcs[$i]
        $chunk = New-Object System.Collections.Generic.List[byte]
        $chunk.Add([byte]($v -band 0x7F))
        $v = $v -shr 7
        while ($v -gt 0) {
            $chunk.Insert(0, [byte](($v -band 0x7F) -bor 0x80))
            $v = $v -shr 7
        }
        $list.AddRange($chunk)
    }
    return , $list.ToArray()
}

function New-SnmpGet {
    param([string]$Oid, [int]$RequestId)
    $ver = ConvertTo-Tlv 0x02 ([byte[]]@(0))
    $community = ConvertTo-Tlv 0x04 ([System.Text.Encoding]::ASCII.GetBytes('public'))
    $rid = ConvertTo-Tlv 0x02 ([byte[]]@((($RequestId -shr 8) -band 0x7F), ($RequestId -band 0xFF)))
    $zero = ConvertTo-Tlv 0x02 ([byte[]]@(0))
    $oidTlv = ConvertTo-Tlv 0x06 (ConvertTo-OidBytes $Oid)
    $varbind = ConvertTo-Tlv 0x30 ([byte[]]($oidTlv + [byte[]]@(5, 0)))
    $varbinds = ConvertTo-Tlv 0x30 $varbind
    $pdu = ConvertTo-Tlv 0xA0 ([byte[]]($rid + $zero + $zero + $varbinds))
    $message = ConvertTo-Tlv 0x30 ([byte[]]($ver + $community + $pdu))
    return , $message
}

function Read-Tlv {
    param([byte[]]$Buf, [int]$Pos)
    $tag = [int]$Buf[$Pos]
    $len = [int]$Buf[$Pos + 1]
    $start = $Pos + 2
    if ($len -band 0x80) {
        $count = $len -band 0x7F
        $len = 0
        for ($i = 0; $i -lt $count; $i++) { $len = ($len -shl 8) -bor [int]$Buf[$start + $i] }
        $start += $count
    }
    return [pscustomobject]@{ Tag = $tag; Start = $start; Length = $len; End = $start + $len }
}

function Read-SnmpResponse {
    param([byte[]]$Buf)
    $msg = Read-Tlv $Buf 0
    $ver = Read-Tlv $Buf $msg.Start
    $community = Read-Tlv $Buf $ver.End
    $pdu = Read-Tlv $Buf $community.End
    if ($pdu.Tag -ne 0xA2) { return $null }
    $rid = Read-Tlv $Buf $pdu.Start
    $errStatus = Read-Tlv $Buf $rid.End
    $errIndex = Read-Tlv $Buf $errStatus.End
    $varbinds = Read-Tlv $Buf $errIndex.End
    $varbind = Read-Tlv $Buf $varbinds.Start
    $name = Read-Tlv $Buf $varbind.Start
    $value = Read-Tlv $Buf $name.End
    $requestId = 0
    for ($i = $rid.Start; $i -lt $rid.End; $i++) { $requestId = ($requestId -shl 8) -bor [int]$Buf[$i] }
    $bytes = New-Object byte[] $value.Length
    [Array]::Copy($Buf, $value.Start, $bytes, 0, $value.Length)
    return [pscustomobject]@{ RequestId = $requestId; ErrorStatus = [int]$Buf[$errStatus.Start]; Tag = $value.Tag; Value = $bytes }
}

function Invoke-SnmpGet {
    param([string]$Oid)
    $requestId = Get-Random -Minimum 4096 -Maximum 32767
    $packet = New-SnmpGet $Oid $requestId
    $udp = New-Object System.Net.Sockets.UdpClient
    try {
        $udp.Client.ReceiveTimeout = 1500
        $udp.Connect($script:PrinterIp, $script:PrinterPort)
        for ($try = 1; $try -le 3; $try++) {
            [void]$udp.Send($packet, $packet.Length)
            try {
                while ($true) {
                    $remote = New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Any), 0
                    $data = $udp.Receive([ref]$remote)
                    $response = Read-SnmpResponse $data
                    if ($response -and $response.RequestId -eq $requestId) { return $response }
                }
            }
            catch { Start-Sleep -Milliseconds 200 }
        }
    }
    finally { $udp.Close() }
    throw "Принтер $($script:PrinterIp) не отвечает. Проверь, что он включён и в той же сети."
}

function Find-EpsonPrinter {
    $found = @{}
    $targets = New-Object System.Collections.Generic.List[string]
    $targets.Add('255.255.255.255')
    foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($nic.OperationalStatus -ne 'Up') { continue }
        foreach ($a in $nic.GetIPProperties().UnicastAddresses) {
            if ($a.Address.AddressFamily -ne 'InterNetwork' -or $null -eq $a.IPv4Mask) { continue }
            $addr = $a.Address.GetAddressBytes()
            $mask = $a.IPv4Mask.GetAddressBytes()
            if ($addr[0] -eq 127 -or $addr[0] -eq 169) { continue }
            $broadcast = for ($i = 0; $i -lt 4; $i++) { $addr[$i] -bor (255 -bxor $mask[$i]) }
            $targets.Add(($broadcast -join '.'))
        }
    }
    try { Get-PrinterPort | Where-Object { $_.PrinterHostAddress } | ForEach-Object { $targets.Add($_.PrinterHostAddress) } } catch { }
    try { Get-NetNeighbor -AddressFamily IPv4 | Where-Object { $_.State -ne 'Unreachable' -and $_.State -ne 'Permanent' } | ForEach-Object { $targets.Add($_.IPAddress) } } catch { }

    $udp = New-Object System.Net.Sockets.UdpClient 0
    try {
        $udp.EnableBroadcast = $true
        $udp.Client.ReceiveTimeout = 500
        $packet = New-SnmpGet $ModelOid (Get-Random -Minimum 4096 -Maximum 32767)
        foreach ($t in ($targets | Select-Object -Unique)) {
            try { [void]$udp.Send($packet, $packet.Length, $t, $script:PrinterPort) } catch { }
        }
        $deadline = (Get-Date).AddSeconds(5)
        while ((Get-Date) -lt $deadline) {
            try {
                $remote = New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Any), 0
                $data = $udp.Receive([ref]$remote)
                $response = Read-SnmpResponse $data
                if ($response -and $response.Tag -eq 0x04) {
                    $title = [System.Text.Encoding]::ASCII.GetString($response.Value)
                    if ($title -match 'EPSON') { $found[$remote.Address.ToString()] = $title }
                }
            }
            catch { }
        }
    }
    finally { $udp.Close() }
    return $found
}

# ---------- Команды Epson ----------

function Invoke-EpsonCtrl {
    param([string]$Command, [byte[]]$Payload)
    $bytes = New-Object System.Collections.Generic.List[byte]
    $bytes.AddRange([System.Text.Encoding]::ASCII.GetBytes($Command))
    $bytes.Add([byte]($Payload.Length -band 0xFF))
    $bytes.Add([byte](($Payload.Length -shr 8) -band 0xFF))
    $bytes.AddRange($Payload)
    $oid = $CtrlPrefix + '.' + (($bytes | ForEach-Object { [int]$_ }) -join '.')
    return (Get-OidReply $oid)
}

function Get-OidReply {
    param([string]$Oid)
    $response = Invoke-SnmpGet $Oid
    if ($response.ErrorStatus -ne 0 -or $response.Tag -ne 0x04) { return $null }
    return [pscustomobject]@{ Bytes = $response.Value; Text = [System.Text.Encoding]::GetEncoding(28591).GetString($response.Value) }
}

function Read-Eeprom {
    param([int]$Address)
    $payload = [byte[]]@($ReadKey[0], $ReadKey[1], 65, 190, 160, ($Address -band 0xFF), (($Address -shr 8) -band 0xFF))
    $reply = Invoke-EpsonCtrl '||' $payload
    if ($null -eq $reply) { return $null }
    if ($reply.Text -match 'EE:([0-9A-Fa-f]{4})([0-9A-Fa-f]{2});') {
        if ([Convert]::ToInt32($Matches[1], 16) -ne $Address) { throw "Принтер ответил про другой адрес памяти: $($Matches[1])" }
        return [Convert]::ToInt32($Matches[2], 16)
    }
    return $null
}

function Write-Eeprom {
    param([int]$Address, [int]$Value)
    $head = @($ReadKey[0], $ReadKey[1], 66, 189, 33, ($Address -band 0xFF), (($Address -shr 8) -band 0xFF), $Value)
    $reply = Invoke-EpsonCtrl '||' ([byte[]]($head + $WriteKey))
    if ($null -eq $reply -or $reply.Text -notmatch ':OK;') { throw ('Принтер отклонил запись по адресу 0x{0:X}' -f $Address) }
    $back = Read-Eeprom $Address
    if ($back -ne $Value) { throw ('Запись по адресу 0x{0:X} не сохранилась: читается {1}, ожидалось {2}' -f $Address, $back, $Value) }
}

function Get-PrinterState {
    $state = [pscustomobject]@{ StatusCode = $null; ErrorCode = $null; Serial = ''; Box = '' }
    $marker = "BDC ST2`r`n"
    $reply = Invoke-EpsonCtrl 'st' ([byte[]]@(1))
    if ($null -eq $reply -or $reply.Text.IndexOf($marker) -lt 0) { $reply = Get-OidReply $StatusOid }
    if ($null -eq $reply -or $reply.Text.IndexOf($marker) -lt 0) { return $state }
    $start = $reply.Text.IndexOf($marker)
    $b = $reply.Bytes
    $p = $start + 9
    $end = [Math]::Min($p + 2 + [int]$b[$p] + 256 * [int]$b[$p + 1], $b.Length)
    $p += 2
    while ($p + 2 -le $end) {
        $type = [int]$b[$p]
        $n = [int]$b[$p + 1]
        $p += 2
        if ($p + $n -gt $end) { break }
        if ($type -eq 0x01 -and $n -ge 1) { $state.StatusCode = [int]$b[$p] }
        elseif ($type -eq 0x02 -and $n -ge 1) { $state.ErrorCode = [int]$b[$p] }
        elseif ($type -eq 0x40 -and $n -ge 1) { $state.Serial = [System.Text.Encoding]::ASCII.GetString($b, $p, $n).Trim([char]0, [char]32) }
        elseif ($type -eq 0x37 -and $n -ge 2) { $state.Box = (@($b[$p..($p + $n - 1)]) | ForEach-Object { '{0:X2}' -f $_ }) -join ' ' }
        $p += $n
    }
    if (-not $state.Serial) {
        $answer = Get-OidReply $SerialOid
        if ($answer) { $state.Serial = $answer.Text.Trim([char]0, [char]32) }
    }
    return $state
}

function Get-WasteCounters {
    try {
        $v = @{}
        foreach ($a in 0x2F, 0x30, 0x31, 0x32, 0x33, 0xFC, 0xFD, 0xFE) {
            $v[$a] = Read-Eeprom $a
            if ($null -eq $v[$a]) { return $null }
        }
    }
    catch { return $null }
    $c1 = (($v[0x2F] -band 0x0F) -shl 16) + ($v[0x31] -shl 8) + $v[0x30]
    $c2 = ((($v[0x2F] -band 0xF0) -shr 4) -shl 16) + ($v[0x33] -shl 8) + $v[0x32]
    $c3 = ($v[0xFE] -shl 16) + ($v[0xFD] -shl 8) + $v[0xFC]
    return @([Math]::Round($c1 / 63.46, 1), [Math]::Round($c2 / 34.16, 1), [Math]::Round($c3 / 13.0, 1))
}

# ---------- Действия ----------

function Get-StatusName($code) {
    if ($null -eq $code) { return 'неизвестно' }
    switch ($code) {
        0x00 { 'ошибка' }
        0x02 { 'занят' }
        0x03 { 'ожидание' }
        0x04 { 'готов к печати' }
        0x07 { 'прочистка' }
        default { 'код 0x{0:X2}' -f $code }
    }
}

function Get-ErrorName($code) {
    if ($null -eq $code) { return 'нет' }
    switch ($code) {
        0x00 { 'фатальная ошибка' }
        0x02 { 'открыта крышка' }
        0x04 { 'замятие бумаги' }
        0x05 { 'нет чернил' }
        0x06 { 'нет бумаги' }
        0x10 { 'переполнен памперс (счётчик впитывающей подкладки)' }
        0x41 { 'требуется обслуживание' }
        0x47 { 'печать заблокирована' }
        default { 'код 0x{0:X2}' -f $code }
    }
}

function Show-State {
    $s = Get-PrinterState
    $script:LastState = $s
    Write-Msg ''
    Write-Msg ('Принтер:        {0}  ({1})' -f $script:Model, $script:PrinterIp)
    Write-Msg ('Серийный номер: {0}' -f $s.Serial)
    Write-Msg ('Состояние:      {0}' -f (Get-StatusName $s.StatusCode))
    Write-Msg ('Ошибка:         {0}' -f (Get-ErrorName $s.ErrorCode))
    if ($s.Box) { Write-Msg ('Блок подкладки: {0}' -f $s.Box) }
    $c = Get-WasteCounters
    $script:EepromOpen = [bool]$c
    if ($c) {
        Write-Msg ('Подкладка 1:    {0} %' -f $c[0])
        Write-Msg ('Подкладка 2:    {0} %' -f $c[1])
        Write-Msg ('Подкладка 3:    {0} %' -f $c[2])
        Write-Msg 'Память принтера по сети открыта: доступен постоянный сброс.' -ForegroundColor Green
    }
    else {
        Write-Msg 'Память принтера по сети закрыта прошивкой: по сети доступен только временный сброс.' -ForegroundColor Yellow
    }
}

function Show-PadWarning {
    Write-Msg 'Внимание: сброс обнуляет только счётчик, сами чернила в подкладке остаются.' -ForegroundColor Yellow
    Write-Msg 'Подкладку надо промыть/заменить или вывести слив в бутылку, иначе чернила потекут.' -ForegroundColor Yellow
}

function Confirm-Step($question) {
    if ($Yes) { return $true }
    if ($script:Ui) {
        $choice = [System.Windows.Forms.MessageBox]::Show($script:Ui.Form, $question, 'Подтверждение', 'YesNo', 'Warning', 'Button2')
        return $choice -eq 'Yes'
    }
    $answer = Read-Host "$question Напиши ДА"
    return @('да', 'yes', 'da') -contains $answer.Trim().ToLower()
}

function Invoke-TempReset {
    $s = Get-PrinterState
    if (-not $s.Serial) { throw 'Принтер не сообщил серийный номер, временный сброс невозможен.' }
    Show-PadWarning
    $sha = [System.Security.Cryptography.SHA1]::Create().ComputeHash([System.Text.Encoding]::ASCII.GetBytes($s.Serial))
    $reply = Invoke-EpsonCtrl 'rw' ([byte[]](@(1, 0) + $sha))
    if ($reply -and $reply.Text -match 'rw:' -and $reply.Text -match ':OK;') {
        Write-Msg 'Принтер принял временный сброс.' -ForegroundColor Green
        Start-Sleep -Seconds 3
        Show-State
        Write-Msg 'Сброс держится до выключения принтера. После следующего включения запусти его снова.'
    }
    else {
        $text = 'пусто'
        if ($reply) { $text = $reply.Text -replace '[^\x20-\x7E]', ' ' }
        throw "Принтер не подтвердил временный сброс. Ответ: $text"
    }
}

function Invoke-FullReset {
    if ($script:Model -notmatch 'L325\d') { throw "Адреса памяти проверены только для L325x, а это $($script:Model). Запись отменена." }
    $before = [ordered]@{}
    $addresses = @($ResetPlan | ForEach-Object { $_[0] }) + $CommitAddress
    foreach ($a in $addresses) {
        $value = Read-Eeprom $a
        if ($null -eq $value) { throw 'Память принтера по сети закрыта прошивкой. Используй временный сброс.' }
        $before[('0x{0:X}' -f $a)] = $value
    }
    $serial = (Get-PrinterState).Serial
    $name = 'backup-{0}-{1}.txt' -f ($serial -replace '[^\w-]', ''), (Get-Date -Format 'yyyyMMdd-HHmmss')
    $path = Join-Path $PSScriptRoot $name
    $lines = @("serial=$serial") + @($before.Keys | ForEach-Object { '{0}=0x{1:X2}' -f $_, $before[$_] })
    Set-Content -Path $path -Value $lines -Encoding ASCII
    Write-Msg "Бэкап сохранён: $path"
    Show-PadWarning
    if (-not (Confirm-Step 'Записать новые значения в память принтера?')) { Write-Msg 'Отменено.'; return }
    try {
        foreach ($pair in $ResetPlan) { Write-Eeprom $pair[0] $pair[1] }
        $flag = Read-Eeprom $CommitAddress
        $newFlag = $flag -band 0xFE
        if ($newFlag -ne $flag) { Write-Eeprom $CommitAddress $newFlag }
    }
    catch {
        Write-Msg "Запись прервана. Прежние значения сохранены в бэкапе, их можно вернуть." -ForegroundColor Red
        throw
    }
    Write-Msg 'Сброс записан и проверен чтением.' -ForegroundColor Green
    Write-Msg 'Теперь выключи принтер кнопкой, подожди 10 секунд и включи снова.'
}

function Invoke-Restore {
    $path = $BackupFile
    if (-not $path) {
        $latest = Get-ChildItem -Path $PSScriptRoot -Filter 'backup-*.txt' | Sort-Object LastWriteTime | Select-Object -Last 1
        if (-not $latest) { throw 'Бэкапов рядом со скриптом нет.' }
        $path = $latest.FullName
    }
    $lines = @(Get-Content -Path $path)
    $saved = $lines[0] -replace '^serial=', ''
    $current = (Get-PrinterState).Serial
    if ($saved -ne $current) { throw "Бэкап от другого принтера ($saved), а сейчас подключён $current." }
    Write-Msg "Бэкап: $path"
    if (-not (Confirm-Step 'Вернуть значения из бэкапа?')) { Write-Msg 'Отменено.'; return }
    foreach ($line in $lines) {
        if ($line -match '^0x([0-9A-Fa-f]+)=0x([0-9A-Fa-f]{2})$') {
            Write-Eeprom ([Convert]::ToInt32($Matches[1], 16)) ([Convert]::ToInt32($Matches[2], 16))
        }
    }
    Write-Msg 'Значения возвращены. Выключи и включи принтер.' -ForegroundColor Green
}

function Connect-Printer {
    param([string]$Address)
    $script:PrinterIp = $Address
    $response = Invoke-SnmpGet $ModelOid
    $script:Model = [System.Text.Encoding]::ASCII.GetString($response.Value).Trim([char]0, [char]32)
}

function Select-Printer {
    if (-not $script:PrinterIp) {
        Write-Msg 'Ищу принтер Epson в сети...'
        $found = Find-EpsonPrinter
        $keys = @($found.Keys)
        if ($keys.Count -eq 1) { $script:PrinterIp = $keys[0] }
        elseif ($keys.Count -gt 1) {
            for ($i = 0; $i -lt $keys.Count; $i++) { Write-Msg ('{0} - {1}  {2}' -f ($i + 1), $keys[$i], $found[$keys[$i]]) }
            $script:PrinterIp = $keys[[int](Read-Host 'Номер принтера') - 1]
        }
        else { $script:PrinterIp = (Read-Host 'Принтер не нашёлся. Введи его IP-адрес').Trim() }
    }
    Connect-Printer $script:PrinterIp
}

function Show-Menu {
    Show-State
    while ($true) {
        Write-Msg ''
        Write-Msg '1 - Состояние (ничего не меняет)'
        Write-Msg '2 - Временный сброс (до выключения принтера)'
        Write-Msg '3 - Постоянный сброс (пишет в память принтера, сначала бэкап)'
        Write-Msg '4 - Вернуть значения из бэкапа'
        Write-Msg '0 - Выход'
        $choice = (Read-Host 'Выбор').Trim()
        try {
            switch ($choice) {
                '1' { Show-State }
                '2' { Invoke-TempReset }
                '3' { Invoke-FullReset }
                '4' { Invoke-Restore }
                '0' { return }
            }
        }
        catch { Write-Msg ('ОШИБКА: {0}' -f $_.Exception.Message) -ForegroundColor Red }
    }
}

# ---------- Окно ----------

function Update-Header {
    $header = $script:Ui.Header
    $s = $script:LastState
    if ($null -eq $s -or $null -eq $s.StatusCode) {
        $header.Text = 'Принтер не подключён'
        $header.BackColor = [System.Drawing.Color]::DimGray
    }
    elseif ($s.ErrorCode -eq 0x10) {
        $header.Text = 'Памперс переполнен: печать заблокирована'
        $header.BackColor = [System.Drawing.Color]::Firebrick
    }
    elseif ($null -ne $s.ErrorCode) {
        $header.Text = 'Ошибка принтера: ' + (Get-ErrorName $s.ErrorCode)
        $header.BackColor = [System.Drawing.Color]::DarkOrange
    }
    else {
        $header.Text = 'Ошибок нет, можно печатать'
        $header.BackColor = [System.Drawing.Color]::ForestGreen
    }
}

function Set-Buttons([bool]$Busy) {
    $u = $script:Ui
    $ready = (-not $Busy) -and ($null -ne $script:LastState) -and ($null -ne $script:LastState.StatusCode)
    $u.Find.Enabled = -not $Busy
    $u.Check.Enabled = -not $Busy
    $u.Temp.Enabled = $ready
    $u.Full.Enabled = $ready -and $script:EepromOpen
    $u.Restore.Enabled = $ready -and $script:EepromOpen -and [bool](Get-ChildItem -Path $PSScriptRoot -Filter 'backup-*.txt')
}

function Invoke-GuiAction {
    param([scriptblock]$Body, [switch]$Search)
    $u = $script:Ui
    Set-Buttons $true
    $u.Form.UseWaitCursor = $true
    [System.Windows.Forms.Application]::DoEvents()
    try {
        $address = $u.Ip.Text.Trim()
        if ($Search -or -not $address) {
            Write-Msg 'Ищу принтер Epson в сети, это несколько секунд...'
            $found = Find-EpsonPrinter
            if ($found.Count -eq 0) {
                $script:LastState = $null
                throw 'Принтер не нашёлся. Впиши его IP-адрес и нажми «Проверить состояние».'
            }
            foreach ($key in $found.Keys) { Write-Msg ('Найден: {0}  {1}' -f $key, $found[$key]) }
            $address = @($found.Keys)[0]
            $u.Ip.Text = $address
        }
        try { Connect-Printer $address }
        catch { $script:LastState = $null; throw }
        & $Body
    }
    catch { Write-Msg ('ОШИБКА: {0}' -f $_.Exception.Message) }
    finally {
        $u.Form.UseWaitCursor = $false
        Update-Header
        Set-Buttons $false
    }
}

function New-ToolButton([string]$Text, [int]$X, [int]$Y, [int]$Width, [int]$Height) {
    $button = New-Object System.Windows.Forms.Button
    $button.Text = $Text
    $button.SetBounds($X, $Y, $Width, $Height)
    $button.Enabled = $false
    return $button
}

function New-MainForm {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()

    $form = New-Object System.Windows.Forms.Form
    $form.Text = 'Epson L3250: сброс памперса'
    $form.Font = New-Object System.Drawing.Font('Segoe UI', 10)
    $form.ClientSize = New-Object System.Drawing.Size(660, 582)
    $form.FormBorderStyle = 'FixedSingle'
    $form.MaximizeBox = $false
    $form.StartPosition = 'CenterScreen'

    $header = New-Object System.Windows.Forms.Label
    $header.SetBounds(12, 12, 636, 46)
    $header.TextAlign = 'MiddleCenter'
    $header.Font = New-Object System.Drawing.Font('Segoe UI', 13, [System.Drawing.FontStyle]::Bold)
    $header.ForeColor = [System.Drawing.Color]::White
    $header.BackColor = [System.Drawing.Color]::DimGray
    $header.Text = 'Ищу принтер...'

    $ipLabel = New-Object System.Windows.Forms.Label
    $ipLabel.SetBounds(12, 74, 98, 24)
    $ipLabel.Text = 'IP принтера:'

    $ipBox = New-Object System.Windows.Forms.TextBox
    $ipBox.SetBounds(112, 71, 200, 26)
    $ipBox.Text = $script:PrinterIp

    $find = New-ToolButton 'Найти заново' 322 68 150 32

    $log = New-Object System.Windows.Forms.TextBox
    $log.SetBounds(12, 112, 636, 298)
    $log.Multiline = $true
    $log.ReadOnly = $true
    $log.ScrollBars = 'Vertical'
    $log.BackColor = [System.Drawing.Color]::White
    $log.Font = New-Object System.Drawing.Font('Consolas', 9.5)

    $check = New-ToolButton 'Проверить состояние' 12 422 312 46
    $temp = New-ToolButton 'Сбросить (временно)' 336 422 312 46
    $temp.Font = New-Object System.Drawing.Font('Segoe UI', 11, [System.Drawing.FontStyle]::Bold)
    $full = New-ToolButton 'Сбросить навсегда' 12 476 312 40
    $restore = New-ToolButton 'Вернуть из бэкапа' 336 476 312 40

    $note = New-Object System.Windows.Forms.Label
    $note.SetBounds(12, 526, 636, 48)
    $note.ForeColor = [System.Drawing.Color]::Firebrick
    $note.Text = 'Сброс обнуляет только счётчик. Подкладку надо промыть, заменить или вывести слив в бутылку, иначе чернила потекут.'

    $form.Controls.AddRange([System.Windows.Forms.Control[]]@($header, $ipLabel, $ipBox, $find, $log, $check, $temp, $full, $restore, $note))
    $script:Ui = @{ Form = $form; Header = $header; Ip = $ipBox; Find = $find; Log = $log; Check = $check; Temp = $temp; Full = $full; Restore = $restore }

    $find.Add_Click({ Invoke-GuiAction -Search -Body { Show-State } })
    $check.Add_Click({ Invoke-GuiAction -Body { Show-State } })
    $temp.Add_Click({ Invoke-GuiAction -Body { Invoke-TempReset } })
    $full.Add_Click({ Invoke-GuiAction -Body { Invoke-FullReset } })
    $restore.Add_Click({ Invoke-GuiAction -Body { Invoke-Restore } })
    $form.Add_Shown({
        # При первом запуске Windows иногда открывает окно свёрнутым.
        $script:Ui.Form.WindowState = 'Minimized'
        $script:Ui.Form.WindowState = 'Normal'
        $script:Ui.Form.Activate()
        $script:Ui.Ip.Select(0, 0)
        Invoke-GuiAction -Body { Show-State }
    })
    return $form
}

# ---------- Запуск ----------

if ($Action -ne 'load') {
    try {
        if ($Action -eq 'gui') {
            [void](New-MainForm).ShowDialog()
        }
        else {
            try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
            Select-Printer
            switch ($Action) {
                'status' { Show-State }
                'temp' { Invoke-TempReset }
                'full' { Invoke-FullReset }
                'restore' { Invoke-Restore }
                'menu' { Show-Menu }
            }
        }
    }
    catch {
        if ($Action -eq 'gui') {
            Add-Type -AssemblyName System.Windows.Forms
            [void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message, 'Ошибка')
        }
        else { Write-Host ('ОШИБКА: {0}' -f $_.Exception.Message) -ForegroundColor Red }
        exit 1
    }
}
