<#
    Pruebas de EviDumpWin. Necesitan Pester 5:

        Install-Module Pester -MinimumVersion 5.0 -Force -SkipPublisherCheck
        Invoke-Pester .\tests

    No adquieren nada del equipo: las consultas a Windows se sustituyen por datos
    falsos y el caso se crea en una carpeta temporal.
#>
BeforeAll {
    # Comandos que solo existen en Windows, para poder ejecutar las pruebas en cualquier sistema.
    if (-not (Get-Command Get-WinEvent -ErrorAction SilentlyContinue)) {
        function global:Get-WinEvent { param($ListLog, $LogName, $FilterHashtable, $MaxEvents) }
    }
    $script:Guion = Join-Path $PSScriptRoot '../EviDumpWin.ps1'
    . $script:Guion
    $ErrorActionPreference = 'Stop'

    # Prepara un caso vacio, como hace Setup pero sin preguntar nada.
    function NuevoCaso([string]$nombre) {
        $script:CaseRoot = Join-Path $TestDrive $nombre
        $script:Dirs = [ordered]@{}
        foreach ($d in 'Reports', 'Logs', 'Json', 'Csv', 'Raw', 'Files', 'Registry', 'Events', 'Browser', 'Timeline') {
            $script:Dirs[$d] = Join-Path $script:CaseRoot $d
            New-Item -ItemType Directory -Path $script:Dirs[$d] -Force | Out-Null
        }
        $script:HashPath = Join-Path $script:Dirs.Reports 'hash_manifest_sha256.csv'
        $script:Copies.Clear(); $script:Findings.Clear(); $script:Data = @{}
    }
}

Describe 'Nombres y copias' {
    It 'recorta los nombres largos sin perder la extension' {
        $n = Safe (('a' * 130) + '.lnk')
        $n.Length | Should -Be 120
        $n | Should -BeLike '*.lnk'
    }
    It 'no pisa una copia cuando dos ficheros acaban con el mismo nombre' {
        NuevoCaso 'copias'
        $origen = Join-Path $TestDrive 'origen'
        New-Item -ItemType Directory -Path $origen -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $origen 'a b.txt') 'uno'
        Set-Content -LiteralPath (Join-Path $origen 'a_b.txt') 'dos'
        $r = CopyTree $origen (Join-Path $script:Dirs.Files 'Recent') -NoVss
        $r.Copiados | Should -Be 2
        $copias = Get-ChildItem (Join-Path $script:Dirs.Files 'Recent') | Get-Content | Sort-Object
        $copias | Should -Be 'dos', 'uno'
        @($script:Copies.Destino | Select-Object -Unique).Count | Should -Be 2
    }
    It 'conserva y registra las fechas originales, tambien la de ultimo acceso' {
        NuevoCaso 'fechas'
        $f = Join-Path $TestDrive 'viejo.txt'
        Set-Content -LiteralPath $f 'x'
        $fi = Get-Item -LiteralPath $f
        $fi.LastWriteTimeUtc = '2020-02-03 04:05:06'
        $fi.LastAccessTimeUtc = '2020-01-01 10:00:00'
        CopyFile $f $script:Dirs.Files -NoVss | Should -BeTrue
        $script:Copies[0].OrigenAccesoUtc | Should -Be '2020-01-01 10:00:00'
        $script:Copies[0].OrigenModificacionUtc | Should -Be '2020-02-03 04:05:06'
        (Get-Item (Join-Path $script:Dirs.Files 'viejo.txt')).LastWriteTimeUtc | Should -Be ([datetime]'2020-02-03 04:05:06')
    }
}

Describe 'Carpetas de usuario' {
    BeforeAll { $perfil = [pscustomobject]@{ SID = 'S-1-5-21-1'; LocalPath = (Join-Path $TestDrive 'ana') } }
    It 'sigue el Escritorio movido a OneDrive' {
        Mock RegValue { '%USERPROFILE%\OneDrive\Escritorio' }
        UserDir $perfil 'Desktop' | Should -Be ($perfil.LocalPath + '\OneDrive\Escritorio')
    }
    It 'usa la carpeta normal si el registro no dice nada' {
        Mock RegValue { $null }
        UserDir $perfil 'Desktop' | Should -Be (Join-Path $perfil.LocalPath 'Desktop')
    }
}

Describe 'Artefactos binarios' {
    It 'interpreta un $I de la papelera de Windows 10' {
        NuevoCaso 'papelera'
        $ruta = 'C:\Users\ana\nota.txt'
        $texto = [Text.Encoding]::Unicode.GetBytes($ruta + "`0")
        $fecha = [datetime]::new(2026, 3, 4, 5, 6, 7, [DateTimeKind]::Utc)
        $b = [BitConverter]::GetBytes([long]2) + [BitConverter]::GetBytes([long]1234) + [BitConverter]::GetBytes($fecha.ToFileTimeUtc()) + [BitConverter]::GetBytes([int]($ruta.Length + 1)) + $texto
        $f = Join-Path $script:Dirs.Files '$IABC.txt'
        [IO.File]::WriteAllBytes($f, [byte[]]$b)
        $r = ParseRecycleI $f
        $r.RutaOriginal | Should -Be $ruta
        $r.TamanoOriginal | Should -Be 1234
        $r.BorradoUtc | Should -Be '2026-03-04 05:06:07'
        $r.ContenidoPresente | Should -BeFalse
    }
    It 'descifra UserAssist y las fechas SYSTEMTIME' {
        Rot13 'Zvpebfbsg.Jvaqbjf' | Should -Be 'Microsoft.Windows'
        SysTimeStr ([byte[]](0xEA, 7, 12, 0, 5, 0, 25, 0, 10, 0, 30, 0, 5, 0, 0, 0)) | Should -Be '2026-12-25 10:30:05'
    }
}

Describe 'Eventos clave' {
    It 'una avalancha de inicios de sesion no oculta el borrado del log' {
        NuevoCaso 'eventos'
        $script:Level = 2
        # Un registro con 5000 inicios de sesion mas recientes que un 1102.
        Mock Get-WinEvent {
            if ($ListLog) { return }
            if (-not $FilterHashtable -or $FilterHashtable.LogName -ne 'Security') { return }
            $todos = @()
            if ($FilterHashtable.Id -contains 4624) { $todos += 1..[math]::Min(5000, $MaxEvents) | ForEach-Object { [pscustomobject]@{ TimeCreated = Get-Date; LogName = 'Security'; Id = 4624; RecordId = $_; Message = ''; Properties = @() } } }
            if ($FilterHashtable.Id -contains 1102) { $todos += [pscustomobject]@{ TimeCreated = (Get-Date).AddDays(-1); LogName = 'Security'; Id = 1102; RecordId = 1; Message = ''; Properties = @() } }
            $todos | Select-Object -First $MaxEvents
        }
        Mock ExportLog { $true }
        CollectEvents
        CollectFindings
        $script:Findings.Detalle -join "`n" | Should -Match 'Log de Seguridad borrado 1 veces'
    }
}

Describe 'Indicadores' {
    BeforeEach { NuevoCaso 'indicadores' }
    It 'ignora el consumidor WMI que trae Windows y avisa de los demas' {
        $script:Data['wmiConsumers'] = @(
            [pscustomobject]@{ Clase = 'NTEventLogEventConsumer'; Name = 'SCM Event Log Consumer'; CommandLineTemplate = $null; ScriptText = $null }
            [pscustomobject]@{ Clase = 'CommandLineEventConsumer'; Name = 'raro'; CommandLineTemplate = 'cmd /c x'; ScriptText = $null }
        )
        CollectFindings
        @($script:Findings | Where-Object Area -EQ 'Persistencia').Detalle | Should -Be "Consumidor WMI CommandLineEventConsumer 'raro': cmd /c x"
    }
    It 'distingue las rutas escribibles por el usuario' {
        UserWritable 'C:\Users\ana\AppData\Local\x.exe' | Should -BeTrue
        UserWritable 'C:\Program Files\x.exe' | Should -BeFalse
    }
    It 'escapa el HTML de la evidencia en el informe' {
        $sb = [Text.StringBuilder]::new()
        TableHtml $sb @('Valor') @(, @('<script>alert(1)</script>')) 1
        $sb.ToString() | Should -Match '&lt;script&gt;'
        $sb.ToString() | Should -Not -Match '<script>'
    }
}

Describe 'Verificacion del caso' {
    BeforeEach {
        NuevoCaso ('ver_' + [guid]::NewGuid().ToString('N'))
        Set-Content -LiteralPath (Join-Path $script:Dirs.Raw 'uno.txt') 'uno'
        Set-Content -LiteralPath (Join-Path $script:Dirs.Raw 'dos.txt') 'dos'
        Hashes
    }
    It 'da por bueno un caso sin tocar' { VerifyCase $script:CaseRoot | Should -Be 0 }
    It 'detecta un fichero modificado' {
        Add-Content -LiteralPath (Join-Path $script:Dirs.Raw 'uno.txt') 'x'
        VerifyCase $script:CaseRoot | Should -Be 2
    }
    It 'detecta un fichero borrado' {
        Remove-Item -LiteralPath (Join-Path $script:Dirs.Raw 'dos.txt')
        VerifyCase $script:CaseRoot | Should -Be 2
    }
    It 'detecta un fichero anadido' {
        Set-Content -LiteralPath (Join-Path $script:Dirs.Raw 'tres.txt') 'tres'
        VerifyCase $script:CaseRoot | Should -Be 2
    }
    It 'detecta un manifiesto cambiado' {
        Add-Content -LiteralPath $script:HashPath '"x","1","y","z"'
        VerifyCase $script:CaseRoot | Should -Be 2
    }
    It 'avisa si la carpeta no es un caso' { VerifyCase $TestDrive | Should -Be 1 }
}
